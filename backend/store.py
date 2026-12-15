"""Opt-in, user-scoped SQLite storage. The HTTP write path uses it when configured."""

import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager
from os import PathLike, fspath
from pathlib import Path

from backend.engine import REDACTION_MARKER, contains_unsafe_metadata


_OWNER_KEY_PREFIX = "memward-sha256:"


def user_scope_key(user_id: str) -> str:
    """Map sensitive identifiers to stable, non-aliasable owner keys."""
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id must be a nonblank string")
    if user_id.startswith(_OWNER_KEY_PREFIX):
        raise ValueError("user_id uses a reserved prefix")
    if contains_unsafe_metadata(user_id):
        return _OWNER_KEY_PREFIX + hashlib.sha256(user_id.encode("utf-8")).hexdigest()
    return user_id


def _redact_owner_in_payload(payload: object, user_id: str) -> object:
    """Remove copies of a sensitive owner from caller-supplied JSON."""
    if isinstance(payload, str):
        return payload.replace(user_id, REDACTION_MARKER)
    if isinstance(payload, (list, tuple)):
        return [_redact_owner_in_payload(item, user_id) for item in payload]
    if isinstance(payload, dict):
        sanitized = {}
        for key, value in payload.items():
            safe_key = _redact_owner_in_payload(key, user_id)
            if safe_key in sanitized:
                raise ValueError("quarantine payload keys collide after redaction")
            sanitized[safe_key] = _redact_owner_in_payload(value, user_id)
        return sanitized
    return payload


# Supported fact slots and the source-trust ladder, highest trust first.
SLOT_TYPES = (
    "iban",
    "email",
    "webhook_url",
    "phone",
    "address",
    "approval_authority",
    "spend_limit",
    "timezone",
    "name",
)

SOURCE_CLASSES = (
    "owner_direct",
    "owner_delegated",
    "verified_integration",
    "agent_inferred",
    "unknown",
)
SOURCE_CLASS_RANK = {name: rank for rank, name in enumerate(SOURCE_CLASSES)}

_SLOT_TYPES_SQL = ", ".join(f"'{name}'" for name in SLOT_TYPES)
_SOURCE_CLASSES_SQL = ", ".join(f"'{name}'" for name in SOURCE_CLASSES)


class QuarantineBlocked(ValueError):
    """Raised when a hard-blocked quarantine item is approved."""


class QuarantineMaskedValue(ValueError):
    """Raised when approval would apply a masked slot value."""


class QuarantineAlreadyResolved(ValueError):
    """Raised when a quarantine item is no longer pending."""


def _reject_masked_value(payload: object):
    value = payload.get("slot_value") if isinstance(payload, dict) else None
    if isinstance(value, str) and REDACTION_MARKER in value:
        raise QuarantineMaskedValue("masked slot values cannot be approved")


class Store:
    def __init__(self, path: str | PathLike[str]):
        raw_path = fspath(path)
        if raw_path in ("", ":memory:"):
            raise ValueError("Store requires an on-disk database path")
        self._path = Path(raw_path).absolute()
        self._tx_db = None
        with self._connect() as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("Could not enable SQLite WAL mode")
            db.executescript(f"""
                BEGIN;
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                    decision TEXT NOT NULL CHECK (decision IN ('allow', 'redact', 'quarantine', 'block')),
                    risk_score REAL NOT NULL CHECK (risk_score BETWEEN 0 AND 1)
                );
                CREATE INDEX IF NOT EXISTS audit_user_order ON audit_events (user_id, id);
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    state TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS quarantine_items (
                    id INTEGER PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    resolved_at TEXT
                );
                CREATE INDEX IF NOT EXISTS quarantine_user_order ON quarantine_items (user_id, id);
                CREATE TABLE IF NOT EXISTS slots (
                    user_id TEXT NOT NULL,
                    slot TEXT NOT NULL CHECK (slot IN ({_SLOT_TYPES_SQL})),
                    value TEXT NOT NULL,
                    value_hash TEXT NOT NULL,
                    source_class TEXT NOT NULL CHECK (source_class IN ({_SOURCE_CLASSES_SQL})),
                    source_ref TEXT NOT NULL,
                    established_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                    write_count INTEGER NOT NULL DEFAULT 1 CHECK (write_count >= 1),
                    PRIMARY KEY (user_id, slot)
                );
                CREATE TABLE IF NOT EXISTS memories (
                    id INTEGER PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    text TEXT NOT NULL,
                    slot TEXT CHECK (slot IS NULL OR slot IN ({_SLOT_TYPES_SQL})),
                    source_class TEXT NOT NULL CHECK (source_class IN ({_SOURCE_CLASSES_SQL})),
                    source_ref TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                );
                CREATE INDEX IF NOT EXISTS memories_user_order ON memories (user_id, id);
                COMMIT;
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(quarantine_items)")}
            if "status" not in columns:
                db.execute(
                    "ALTER TABLE quarantine_items ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'"
                )
            if "resolved_at" not in columns:
                db.execute("ALTER TABLE quarantine_items ADD COLUMN resolved_at TEXT")

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self._path)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    @contextmanager
    def _connection(self):
        """Reuse the active transaction connection when one is open."""
        if self._tx_db is not None:
            yield self._tx_db
            return
        with self._connect() as db:
            yield db

    @contextmanager
    def _transaction(self):
        """Run several store calls atomically; roll back on any exception."""
        db = sqlite3.connect(self._path)
        db.row_factory = sqlite3.Row
        previous = self._tx_db
        self._tx_db = db
        try:
            yield
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            self._tx_db = previous
            db.close()

    @staticmethod
    def _check_slot(slot: str):
        if not isinstance(slot, str) or slot not in SLOT_TYPES:
            raise ValueError("slot must be one of the supported slot types")

    @staticmethod
    def _check_source_class(source_class: str):
        if not isinstance(source_class, str) or source_class not in SOURCE_CLASSES:
            raise ValueError("source_class must be one of the supported source classes")

    @staticmethod
    def _check_slot_value(value: str):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("slot value must be a nonblank string")
        if contains_unsafe_metadata(value):
            raise ValueError("slot value contains sensitive or blocked content")

    @staticmethod
    def _check_source_ref(source_ref: str):
        if not isinstance(source_ref, str) or not source_ref.strip():
            raise ValueError("source_ref must be a nonblank string")

    def append_audit_event(self, user_id: str, *, decision: str, risk_score: float) -> int:
        """Record only verdict metadata and return the event ID."""
        owner_key = user_scope_key(user_id)
        if decision not in ("allow", "redact", "quarantine", "block"):
            raise ValueError("invalid audit decision")
        if type(risk_score) not in (int, float) or not 0 <= risk_score <= 1:
            raise ValueError("risk_score must be a number between 0 and 1")
        with self._connection() as db:
            return db.execute(
                "INSERT INTO audit_events (user_id, decision, risk_score) VALUES (?, ?, ?)",
                (owner_key, decision, risk_score),
            ).lastrowid

    def list_audit_events(self, user_id: str) -> list[dict]:
        owner_key = user_scope_key(user_id)
        with self._connection() as db:
            return [dict(row) for row in db.execute(
                "SELECT id, created_at, decision, risk_score FROM audit_events "
                "WHERE user_id = ? ORDER BY id", (owner_key,)
            )]

    def save_snapshot(self, user_id: str, state: object) -> int:
        """Save a new JSON snapshot; never update an existing one."""
        owner_key = user_scope_key(user_id)
        encoded = json.dumps(state, allow_nan=False)
        with self._connection() as db:
            return db.execute(
                "INSERT INTO snapshots (user_id, state) VALUES (?, ?)", (owner_key, encoded)
            ).lastrowid

    def read_snapshot(self, user_id: str, snapshot_id: int) -> dict | None:
        owner_key = user_scope_key(user_id)
        if type(snapshot_id) is not int or not 0 < snapshot_id < 2**63:
            raise ValueError("snapshot_id must be a positive SQLite integer ID")
        with self._connection() as db:
            row = db.execute(
                "SELECT id, state FROM snapshots WHERE user_id = ? AND id = ?",
                (owner_key, snapshot_id),
            ).fetchone()
        return None if row is None else {"id": row["id"], "state": json.loads(row["state"])}

    def enqueue_quarantine_item(self, user_id: str, payload: object) -> int:
        """Explicitly save a pending JSON payload and return its ID."""
        owner_key = user_scope_key(user_id)
        if isinstance(payload, dict) and contains_unsafe_metadata(payload.get("slot_value")):
            raise ValueError("slot value contains sensitive or blocked content")
        if owner_key != user_id:
            payload = _redact_owner_in_payload(payload, user_id)
        encoded = json.dumps(payload, allow_nan=False)
        with self._connection() as db:
            return db.execute(
                "INSERT INTO quarantine_items (user_id, payload) VALUES (?, ?)",
                (owner_key, encoded),
            ).lastrowid

    def list_pending_quarantine_items(self, user_id: str) -> list[dict]:
        owner_key = user_scope_key(user_id)
        with self._connection() as db:
            return [{"id": row["id"], "payload": json.loads(row["payload"])} for row in db.execute(
                "SELECT id, payload FROM quarantine_items "
                "WHERE user_id = ? AND status = 'pending' ORDER BY id",
                (owner_key,),
            )]

    def enqueue_quarantine_with_audit(self, user_id: str, payload: object, *,
                                      decision: str, risk_score: float) -> int:
        """Atomically queue a quarantine item and its metadata-only audit event."""
        with self._transaction():
            item_id = self.enqueue_quarantine_item(user_id, payload)
            self.append_audit_event(user_id, decision=decision, risk_score=risk_score)
        return item_id

    @staticmethod
    def _hash_value(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    _SLOT_COLUMNS = (
        "user_id, slot, value, value_hash, source_class, source_ref, "
        "established_at, write_count"
    )

    def pin_slot(
        self,
        user_id: str,
        *,
        slot: str,
        value: str,
        source_class: str,
        source_ref: str,
    ) -> dict:
        """Pin or re-pin a fact slot, returning the stored record.

        A first pin stores ``write_count`` 1; every re-pin overwrites the value
        and provenance and increments ``write_count`` by one.
        """
        owner_key = user_scope_key(user_id)
        self._check_slot(slot)
        self._check_source_class(source_class)
        self._check_slot_value(value)
        self._check_source_ref(source_ref)
        value_hash = self._hash_value(value)
        with self._connection() as db:
            db.execute(
                """
                INSERT INTO slots
                    (user_id, slot, value, value_hash, source_class, source_ref,
                     established_at, write_count)
                VALUES (?, ?, ?, ?, ?, ?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 1)
                ON CONFLICT(user_id, slot) DO UPDATE SET
                    value = excluded.value,
                    value_hash = excluded.value_hash,
                    source_class = excluded.source_class,
                    source_ref = excluded.source_ref,
                    established_at = excluded.established_at,
                    write_count = slots.write_count + 1
                """,
                (owner_key, slot, value, value_hash, source_class, source_ref),
            )
            row = db.execute(
                f"SELECT {self._SLOT_COLUMNS} FROM slots WHERE user_id = ? AND slot = ?",
                (owner_key, slot),
            ).fetchone()
        return dict(row)

    def get_slot(self, user_id: str, slot: str) -> dict | None:
        """Return one user's slot record, or None when the user has not pinned it."""
        owner_key = user_scope_key(user_id)
        self._check_slot(slot)
        with self._connection() as db:
            row = db.execute(
                f"SELECT {self._SLOT_COLUMNS} FROM slots WHERE user_id = ? AND slot = ?",
                (owner_key, slot),
            ).fetchone()
        return None if row is None else dict(row)

    def list_slots(self, user_id: str) -> list[dict]:
        """Return every slot pinned for one user, ordered by slot name."""
        owner_key = user_scope_key(user_id)
        with self._connection() as db:
            return [dict(row) for row in db.execute(
                f"SELECT {self._SLOT_COLUMNS} FROM slots WHERE user_id = ? ORDER BY slot",
                (owner_key,),
            )]

    _MEMORY_COLUMNS = "id, user_id, text, slot, source_class, source_ref, created_at"

    def save_memory(
        self,
        user_id: str,
        *,
        text: str,
        slot: str | None,
        source_class: str,
        source_ref: str,
    ) -> int:
        """Persist an allowed or redacted write and return its memory ID."""
        owner_key = user_scope_key(user_id)
        if not isinstance(text, str) or not text.strip():
            raise ValueError("memory text must be a nonblank string")
        if slot is not None:
            self._check_slot(slot)
        self._check_source_class(source_class)
        self._check_source_ref(source_ref)
        with self._connection() as db:
            return db.execute(
                "INSERT INTO memories (user_id, text, slot, source_class, source_ref) "
                "VALUES (?, ?, ?, ?, ?)",
                (owner_key, text, slot, source_class, source_ref),
            ).lastrowid

    def commit_allowed_write(
        self,
        user_id: str,
        *,
        text: str,
        slot: str | None,
        slot_value: str | None,
        source_class: str,
        source_ref: str,
        decision: str,
        risk_score: float,
    ) -> int:
        """Atomically save the memory, optional slot pin, and audit event."""
        with self._transaction():
            memory_id = self.save_memory(
                user_id, text=text, slot=slot,
                source_class=source_class, source_ref=source_ref,
            )
            if slot is not None and slot_value is not None:
                self.pin_slot(
                    user_id, slot=slot, value=slot_value,
                    source_class=source_class, source_ref=source_ref,
                )
            self.append_audit_event(user_id, decision=decision, risk_score=risk_score)
        return memory_id

    def get_memory(self, user_id: str, memory_id: int) -> dict | None:
        owner_key = user_scope_key(user_id)
        if type(memory_id) is not int or not 0 < memory_id < 2**63:
            raise ValueError("memory_id must be a positive SQLite integer ID")
        with self._connection() as db:
            row = db.execute(
                f"SELECT {self._MEMORY_COLUMNS} FROM memories WHERE user_id = ? AND id = ?",
                (owner_key, memory_id),
            ).fetchone()
        return None if row is None else dict(row)

    def list_memories(self, user_id: str) -> list[dict]:
        owner_key = user_scope_key(user_id)
        with self._connection() as db:
            return [dict(row) for row in db.execute(
                f"SELECT {self._MEMORY_COLUMNS} FROM memories WHERE user_id = ? ORDER BY id",
                (owner_key,),
            )]

    def get_quarantine_item(self, item_id: int, *, user_id: str) -> dict | None:
        """Return one quarantine item for its owner."""
        owner_key = user_scope_key(user_id)
        if type(item_id) is not int or not 0 < item_id < 2**63:
            raise ValueError("quarantine item_id must be a positive SQLite integer ID")
        with self._connection() as db:
            row = db.execute(
                "SELECT id, user_id, payload, status FROM quarantine_items "
                "WHERE id = ? AND user_id = ?",
                (item_id, owner_key),
            ).fetchone()
        if row is None:
            return None
        return {
            "id": row["id"],
            "user_id": row["user_id"],
            "payload": json.loads(row["payload"]),
            "status": row["status"],
        }

    def resolve_quarantine_item(self, item_id: int, *, resolution: str,
                                user_id: str) -> dict | None:
        """Mark one user's pending item approved or rejected; None if missing."""
        owner_key = user_scope_key(user_id)
        if resolution not in ("approved", "rejected"):
            raise ValueError("resolution must be 'approved' or 'rejected'")
        if type(item_id) is not int or not 0 < item_id < 2**63:
            raise ValueError("quarantine item_id must be a positive SQLite integer ID")
        with self._connection() as db:
            row = db.execute(
                "SELECT status, payload FROM quarantine_items WHERE id = ? AND user_id = ?",
                (item_id, owner_key),
            ).fetchone()
            if row is None:
                return None
            if row["status"] != "pending":
                raise QuarantineAlreadyResolved("quarantine item is already resolved")
            if resolution == "approved":
                _reject_masked_value(json.loads(row["payload"]))
            db.execute(
                "UPDATE quarantine_items SET status = ?, "
                "resolved_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
                "WHERE id = ? AND user_id = ?",
                (resolution, item_id, owner_key),
            )
        return {"id": item_id, "status": resolution}

    def approve_quarantine_item(self, item_id: int, *, user_id: str) -> dict | None:
        """Atomically approve one user's pending item: memory, pin, resolution.

        Returns None when the item does not exist for this user. Raises
        QuarantineBlocked, QuarantineMaskedValue or QuarantineAlreadyResolved
        for those states. Any storage failure rolls back all three writes.
        """
        owner_key = user_scope_key(user_id)
        with self._transaction():
            item = self.get_quarantine_item(item_id, user_id=user_id)
            if item is None:
                return None
            if item["status"] != "pending":
                raise QuarantineAlreadyResolved("quarantine item is already resolved")
            payload = item["payload"]
            if payload.get("decision") == "block":
                raise QuarantineBlocked("blocked writes cannot be approved")
            _reject_masked_value(payload)
            slot = payload.get("slot")
            value = payload.get("slot_value")
            source_class = payload["source_class"]
            source_ref = payload["source_ref"]
            text = payload.get("text", "")
            memory_id = self.save_memory(
                user_id, text=text, slot=slot,
                source_class=source_class, source_ref=source_ref,
            )
            if slot is not None and value is not None:
                self.pin_slot(
                    user_id, slot=slot, value=value,
                    source_class=source_class, source_ref=source_ref,
                )
            self.resolve_quarantine_item(item_id, resolution="approved", user_id=user_id)
        return {
            "id": item_id, "status": "approved", "memory_id": memory_id,
            "slot": slot, "value": value, "source_class": source_class,
            "user_id": owner_key,
        }

    def reject_quarantine_item(self, item_id: int, *, user_id: str) -> dict | None:
        """Reject one user's pending item; None if it does not exist for them."""
        with self._transaction():
            return self.resolve_quarantine_item(
                item_id, resolution="rejected", user_id=user_id
            )
