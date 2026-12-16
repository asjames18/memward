"""Isolated API-key pilot; deliberately not a mount of the trusted-local API."""

import hashlib
import json
import os
import re
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import BoundedSemaphore

from anyio import fail_after
from starlette.requests import Request
from starlette.responses import JSONResponse

from backend.engine import REDACTION_MARKER, screen
from backend.gate import SlotGate
from backend.store import (SLOT_TYPES, QuarantineAlreadyResolved, QuarantineBlocked,
                           QuarantineMaskedValue, QuarantineUnsafePayload, Store,
                           UnsafeCheckpoint)

_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_TOKEN = re.compile(r"mwk_[A-Za-z0-9_-]{43}")
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_TARGET = r"([1-9][0-9]{0,18})"
_ACTIONS = (
    ("DELETE", re.compile(r"/v1/memories/" + _TARGET), "delete"),
    ("POST", re.compile(r"/v1/quarantine/" + _TARGET + "/approve"), "approve"),
    ("POST", re.compile(r"/v1/quarantine/" + _TARGET + "/reject"), "reject"),
    ("POST", re.compile(r"/v1/rollback/" + _TARGET), "rollback"),
)
_READS = {"/v1/" + name: name for name in ("slots", "events", "quarantine", "snapshots")}
_MAX_BODY = 8192
_BODY_TIMEOUT = 2
_MAX_REQUESTS = 128  # Per tenant/user lifetime, including rejected gate verdicts.
_UPSTREAM_KEY = "state"


class Fault(Exception):
    def __init__(self, status, detail):
        self.status, self.detail = status, detail


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                      allow_nan=False)


def _digest(value):
    return hashlib.sha256(_json(value).encode("ascii")).hexdigest()


def _response(data, status=200):
    return JSONResponse(data, status, headers={"Cache-Control": "no-store"})


async def unavailable(scope, receive, send):
    if scope["type"] == "lifespan":
        await receive()
        await send({"type": "lifespan.startup.failed", "message": "MemWard unavailable."})
    else:
        await _response({"detail": "MemWard unavailable."}, 503)(scope, receive, send)


@dataclass(frozen=True)
class Principal:
    actor: str
    tenant: str
    user: str
    role: str

    @property
    def scope(self):
        return f"pilot:{self.tenant}:{self.user}"

    @property
    def source(self):
        return "owner_direct" if self.role == "owner" else "unknown"

    @property
    def ref(self):
        return f"{self.scope}:{self.actor}"


class Pilot:
    def __init__(self, env):
        raw = env.get("MEMWARD_PILOT_PRINCIPALS", "")
        if not 1 <= len(raw) <= 16384 or env.get("MEMWARD_DB"):
            raise ValueError("invalid pilot configuration")
        entries = json.loads(raw, object_pairs_hook=_unique)
        if type(entries) is not list or not 1 <= len(entries) <= 32:
            raise ValueError("invalid pilot principals")
        self.principals = {}
        actors = set()
        for entry in entries:
            if (type(entry) is not dict or set(entry) != {"actor", "tenant", "user", "role", "sha256"}
                    or not all(type(v) is str for v in entry.values())
                    or not all(_NAME.fullmatch(entry[k]) for k in ("actor", "tenant", "user"))
                    or entry["role"] not in ("owner", "ingress")
                    or not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"]) or entry["sha256"] in self.principals):
                raise ValueError("invalid pilot principal")
            p = Principal(*(entry[k] for k in ("actor", "tenant", "user", "role")))
            if (p.scope, p.actor) in actors:
                raise ValueError("duplicate pilot actor")
            actors.add((p.scope, p.actor))
            self.principals[entry["sha256"]] = p
        paths = [Path(env.get(f"MEMWARD_PILOT_{name}", "")) for name in ("LEDGER", "UPSTREAM")]
        if any(not p.is_absolute() or not p.parent.is_dir() or (p.exists() and not p.is_file())
               for p in paths):
            raise ValueError("invalid pilot paths")
        if paths[0].resolve() == paths[1].resolve() or (
            all(p.exists() for p in paths) and paths[0].samefile(paths[1])
        ):
            raise ValueError("pilot databases must be distinct")
        # Optional pinned local dependency, not imported by the local/demo app.
        from langgraph.store.sqlite import SqliteStore

        self.paths = tuple(paths)
        self.store = Store(paths[0])
        self._store_type = SqliteStore
        self._slots = BoundedSemaphore(4)
        with self.store._transaction(), self.store._connection() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS pilot_requests (
                id INTEGER PRIMARY KEY, scope TEXT NOT NULL, actor TEXT NOT NULL,
                role TEXT NOT NULL, request_id TEXT NOT NULL, operation TEXT NOT NULL,
                fingerprint TEXT NOT NULL, result TEXT NOT NULL, target TEXT,
                pending INTEGER NOT NULL CHECK (pending IN (0, 1)),
                UNIQUE (scope, actor, role, request_id)
            )""")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS pilot_pending "
                       "ON pilot_requests(scope) WHERE pending = 1")
            db.execute("CREATE INDEX IF NOT EXISTS pilot_history ON pilot_requests(scope, id)")
            with self._upstream() as upstream:
                upstream.setup()

    @contextmanager
    def _upstream(self):
        # One local, synchronous SQLite call at a time under the ledger lock.
        with closing(sqlite3.connect(self.paths[1], isolation_level=None, timeout=1)) as db:
            yield self._store_type(db)

    def _auth(self, request):
        values = request.headers.getlist("authorization")
        if len(values) == 1 and len(values[0]) == 54 and values[0].startswith("Bearer "):
            token = values[0][7:]
            if _TOKEN.fullmatch(token):
                principal = self.principals.get(hashlib.sha256(token.encode("ascii")).hexdigest())
                if principal is not None:
                    return principal
        raise Fault(401, "Authentication required.")

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await receive()
            await send({"type": "lifespan.startup.complete"})
            await receive()
            await send({"type": "lifespan.shutdown.complete"})
            return
        if scope["type"] != "http":
            return
        if not self._slots.acquire(blocking=False):
            await _response({"detail": "Pilot busy."}, 503)(scope, receive, send)
            return
        try:
            try:
                response = await self._http(Request(scope, receive))
            except Fault as exc:
                response = _response({"detail": exc.detail}, exc.status)
            except TimeoutError:
                response = _response({"detail": "Request timed out."}, 408)
            except Exception:
                # Never send exception, path, request bytes or credentials to logs or client.
                response = _response({"detail": "Pilot state not verified."}, 503)
            await response(scope, receive, send)
        finally:
            self._slots.release()

    async def _http(self, request):
        path, method = request.scope["path"], request.method
        headers = request.scope["headers"]
        if len(headers) > 32 or sum(len(k) + len(v) for k, v in headers) > 8192:
            raise Fault(431, "Headers too large.")
        if path == "/health" and method == "GET" and not request.scope["query_string"]:
            return _response({"status": "ok"})
        p = self._auth(request)
        if len(path) > 128 or request.scope["query_string"]:
            raise Fault(404, "Route not found.")
        target = None
        if method == "GET" and path in _READS:
            op = _READS[path]
        elif method == "POST" and path in ("/v1/inspect", "/v1/memories/write"):
            op = path.rsplit("/", 1)[1]
        else:
            for verb, route, op in _ACTIONS:
                match = route.fullmatch(path)
                if method == verb and match and int(match[1]) < 2**63:
                    target = int(match[1])
                    break
            else:
                raise Fault(404, "Route not found.")
        if p.role != "owner" and op not in ("inspect", "write"):
            raise Fault(403, "Role not permitted.")

        raw = bytearray()
        with fail_after(_BODY_TIMEOUT):
            async for chunk in request.stream():
                if len(raw) + len(chunk) > _MAX_BODY:
                    raise Fault(413, "Request too large.")
                raw.extend(chunk)
        try:
            if raw and request.headers.getlist("content-type") != ["application/json"]:
                raise ValueError
            body = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique) if raw else {}
            self._validate(op, body)
        except (ValueError, RecursionError):
            raise Fault(422, "Invalid request.") from None
        request_id = None
        mutation = method != "GET" and op != "inspect"
        if mutation:
            ids = request.headers.getlist("idempotency-key")
            if len(ids) != 1 or not _ID.fullmatch(ids[0]) or _TOKEN.search(ids[0]):
                raise Fault(422, "A valid Idempotency-Key is required.")
            request_id = _digest(ids[0])
        status, data = self._execute(p, op, target, body, request_id)
        return _response(data, status)

    @staticmethod
    def _validate(op, body):
        fields = {"write": {"text", "slot", "slot_value"}, "inspect": {"text"}}.get(op, set())
        if type(body) is not dict or set(body) != fields:
            raise ValueError
        for value in body.values():
            if (type(value) is not str or not value.strip() or len(value) > 1024
                    or _TOKEN.search(value) or "\x00" in value):
                raise ValueError
            value.encode("utf-8")  # reject unpaired surrogates
        if op == "write" and (body["slot"] not in SLOT_TYPES or len(body["slot_value"]) > 256):
            raise ValueError

    def _projection(self, scope):
        return {"memories": self.store.list_memories(scope), "slots": self.store.list_slots(scope)}

    @staticmethod
    def _item(upstream, scope):
        _, tenant, user = scope.split(":")
        item = upstream.get(("memward_pilot_v1", tenant, user), _UPSTREAM_KEY)
        return _digest(item.value) if item is not None else None

    def _head(self, db, scope):
        return db.execute("SELECT id, target FROM pilot_requests WHERE scope = ? "
                          "AND pending = 0 AND target IS NOT NULL ORDER BY id DESC LIMIT 1",
                          (scope,)).fetchone()

    @staticmethod
    def _envelope(revision, state):
        return {"revision": revision, **state}

    def _verify(self, db, upstream, scope, state):
        head = self._head(db, scope)
        expected = None
        if head:
            expected = head["target"]
            if _digest(self._envelope(head["id"], state)) != expected:
                raise Fault(503, "Pilot state not verified.")
        elif any(state.values()):
            raise Fault(503, "Pilot state not verified.")
        if self._item(upstream, scope) != expected:
            raise Fault(503, "Pilot state not verified.")

    def _execute(self, p, op, target, body, request_id):
        scope = p.scope
        fingerprint = _digest([op, target, body])
        with self.store._transaction(), self.store._connection() as db, self._upstream() as upstream:
            pending = db.execute("SELECT id FROM pilot_requests WHERE scope = ? AND pending = 1",
                                 (scope,)).fetchone()
            old = None if request_id is None else db.execute(
                "SELECT * FROM pilot_requests WHERE scope = ? AND actor = ? AND role = ? AND request_id = ?",
                (scope, p.actor, p.role, request_id),
            ).fetchone()
            if old and old["fingerprint"] != fingerprint:
                raise Fault(409, "Idempotency conflict.")
            if pending:
                if not old or old["id"] != pending["id"]:
                    raise Fault(503, "Scope has an unfinished operation.")
                journal_id = old["id"]
            else:
                before = self._projection(scope)
                self._verify(db, upstream, scope, before)
                if old:
                    return json.loads(old["result"])
                if request_id is None:
                    return 200, self._read(p, op, body, before)
                if db.execute("SELECT count(*) FROM pilot_requests WHERE scope = ?", (scope,)).fetchone()[0] >= _MAX_REQUESTS:
                    raise Fault(429, "Scope request budget exhausted.")
                try:
                    with self.store._transaction():
                        result = (200, self._mutate(p, op, target, body))
                except Fault as exc:
                    if exc.status >= 500:
                        raise
                    result = (exc.status, {"detail": exc.detail})
                journal_id = db.execute(
                    "INSERT INTO pilot_requests(scope, actor, role, request_id, operation, fingerprint, result, pending) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                    (scope, p.actor, p.role, request_id, op, fingerprint, _json(result)),
                ).lastrowid
                after = self._projection(scope)
                if after == before:
                    return result
                db.execute("UPDATE pilot_requests SET target = ?, pending = 1 WHERE id = ?",
                           (_digest(self._envelope(journal_id, after)), journal_id))
        # The local mutation AND intent are durable before touching the other DB.
        return self._reconcile(scope, journal_id)

    def _reconcile(self, scope, journal_id):
        with self.store._transaction(), self.store._connection() as db, self._upstream() as upstream:
            row = db.execute("SELECT * FROM pilot_requests WHERE id = ? AND scope = ?",
                             (journal_id, scope)).fetchone()
            state = self._projection(scope)
            if not row["pending"]:
                if db.execute("SELECT 1 FROM pilot_requests WHERE scope = ? AND pending = 1",
                              (scope,)).fetchone():
                    raise Fault(503, "Scope has an unfinished operation.")
                self._verify(db, upstream, scope, state)
                return json.loads(row["result"])
            envelope = self._envelope(journal_id, state)
            if _digest(envelope) != row["target"]:
                raise Fault(503, "Pilot state not verified.")
            actual = self._item(upstream, scope)
            if actual != row["target"]:
                head = self._head(db, scope)
                if actual != (head["target"] if head else None):
                    raise Fault(503, "Pilot state not verified.")
                _, tenant, user = scope.split(":")
                upstream.put(("memward_pilot_v1", tenant, user), _UPSTREAM_KEY, envelope)
                if self._item(upstream, scope) != row["target"]:
                    raise Fault(503, "Pilot state not verified.")
            db.execute("UPDATE pilot_requests SET pending = 0 WHERE id = ?", (journal_id,))
            return json.loads(row["result"])

    def _read(self, p, op, body, state):
        scope = p.scope
        if op == "inspect":
            screened = screen(body["text"])
            # No model and no caller-supplied comparison corpus.
            return {"decision": "block" if screened.decision == "block" else "quarantine",
                    "categories": list(screened.categories) or ["classifier_unavailable"]}
        if op == "slots":
            return {"slots": [{k: pin[k] for k in ("slot", "value_hash", "source_class", "source_ref")}
                              for pin in state["slots"]]}
        if op == "snapshots":
            return {"snapshots": self.store.list_checkpoints(scope)}
        if op == "events":
            return {"events": self.store.list_audit_events(scope), "requests": self._audit(scope)}
        return {"items": [{"id": item["id"], "payload": {k: item["payload"][k] for k in
                           ("decision", "slot", "categories", "source_class", "source_ref")}}
                          for item in self.store.list_pending_quarantine_items(scope)]}

    def _audit(self, scope):
        with self.store._connection() as db:
            return [dict(row) for row in db.execute(
                "SELECT id, actor, role, operation, pending FROM pilot_requests WHERE scope = ? ORDER BY id",
                (scope,),
            )]

    def _mutate(self, p, op, target, body):
        scope = p.scope
        try:
            if op == "write":
                if screen(body["slot_value"]).decision != "pass" or REDACTION_MARKER in body["slot_value"]:
                    raise Fault(422, "Invalid slot value.")
                outcome = SlotGate(self.store).evaluate(user_id=scope, source_class=p.source,
                                                        source_ref=p.ref, **body)
                if "gate_error" in outcome.categories or not (outcome.memory_id or outcome.quarantine_id):
                    raise Fault(503, "Pilot state not verified.")
                return {k: getattr(outcome, k) for k in
                        ("decision", "categories", "memory_id", "quarantine_id", "source_class")}
            if op == "delete":
                status = self.store.delete_memory(scope, target, source_class=p.source, source_ref=p.ref)
                result = {"status": status, "memory_id": target} if status else None
            elif op == "rollback":
                rolled = self.store.rollback(scope, target)
                result = {"status": "restored", "snapshot_id": target,
                          "undo_snapshot_id": rolled["undo_snapshot_id"]} if rolled else None
            else:
                action = self.store.approve_quarantine_item if op == "approve" else self.store.reject_quarantine_item
                item = action(target, user_id=scope)
                result = {k: item[k] for k in ("id", "status", "memory_id") if k in item} if item else None
        except (QuarantineAlreadyResolved, QuarantineBlocked, QuarantineMaskedValue,
                QuarantineUnsafePayload, UnsafeCheckpoint):
            raise Fault(409, "Action not applicable.") from None
        except ValueError:
            raise Fault(422, "Invalid action.") from None
        if result is None:
            raise Fault(404, "Target not found.")
        return result

    def backup(self, destination: Path):
        """Host-only. Copy a verified quiescent pair into a new private directory."""
        with self.store._transaction(), self.store._connection() as db, self._upstream() as upstream:
            if db.execute("SELECT 1 FROM pilot_requests WHERE pending = 1").fetchone():
                raise Fault(503, "Unfinished operations prevent backup.")
            scopes = {p.scope for p in self.principals.values()}
            scopes.update(row[0] for row in db.execute("SELECT DISTINCT scope FROM pilot_requests"))
            for scope in scopes:
                self._verify(db, upstream, scope, self._projection(scope))
            destination.mkdir(mode=0o700)
            # SQLite's backup API includes committed WAL pages. A separate read
            # connection avoids trying to back up from our write-lock connection.
            for path, name in zip(self.paths, ("ledger.sqlite", "upstream.sqlite")):
                output = destination / name
                os.close(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                with closing(sqlite3.connect(path)) as source, closing(sqlite3.connect(output)) as copy:
                    source.backup(copy)
            (destination / "complete").touch(mode=0o600, exist_ok=False)


def create_pilot():
    try:
        return Pilot(os.environ)
    except Exception:
        return unavailable
