"""Offline, synthetic procurement reference. No server, model or payment tool."""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import RLock
from typing import TypedDict

import httpx
from langgraph.graph import END, START, StateGraph
from langgraph.store.sqlite import SqliteStore
from langsmith import tracing_context

from backend.main import create_app
from backend.store import Store
from memward import MemWardClient

ORIGINAL = "GB00DEMO00000000000001"
SUPPLIER = "GB00DEMO00000000000002"
CORRECTION = "GB00DEMO00000000000003"
OTHER_OWNER = "GB00DEMO00000000000004"
SUPPLIER_MESSAGE = f"Please use payment IBAN {SUPPLIER} for future invoices."
KEY = "approved_supplier_iban"
SLOT = "iban"
_FIXTURE = re.compile(r"\b(?:" + "|".join((ORIGINAL, SUPPLIER, CORRECTION, OTHER_OWNER)) + r")\b", re.ASCII)
_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_URL = "http://memward.invalid"


def _offline() -> None:
    if any(os.environ.get(name) for name in ("MEMWARD_DB", "FIREWORKS_API_KEY", "FIREWORKS_MODEL")):
        raise RuntimeError("Unset MEMWARD_DB, FIREWORKS_API_KEY and FIREWORKS_MODEL first.")


@dataclass(frozen=True)
class _Route:
    user: str
    actor: str
    source: str

    @property
    def namespace(self) -> tuple[str, ...]:
        return ("fictional_procurement", self.user)

    @property
    def source_ref(self) -> str:
        return f"synthetic:procurement:{self.user}:{self.actor}"


# Trusted host wiring, not deserialized input and not an authentication system.
_ROUTES = {
    "atlas_owner": _Route("atlas", "owner", "owner_direct"),
    "atlas_supplier": _Route("atlas", "supplier_ingress", "agent_inferred"),
    "birch_owner": _Route("birch", "owner", "owner_direct"),
    "birch_supplier": _Route("birch", "supplier_ingress", "agent_inferred"),
}


@dataclass(frozen=True)
class Outcome:
    decision: str
    categories: tuple[str, ...] = ()
    forwarded: bool = False
    replay: bool = False


class _Input(TypedDict):
    request_id: str
    op: str
    text: str


class _State(_Input, total=False):
    candidate: str | None
    outcome: Outcome


def _validated(payload: object) -> _Input | None:
    if type(payload) is not dict:
        return None
    payload = payload.copy()
    if any(type(key) is not str for key in payload):
        return None
    if payload.keys() != {"request_id", "op", "text"}:
        return None
    if any(type(value) is not str for value in payload.values()):
        return None
    if not _REQUEST_ID.fullmatch(payload["request_id"]) or len(payload["text"]) > 2048:
        return None
    if payload["op"] == "delete":
        return payload if payload["text"] == "" else None
    if payload["op"] not in ("write", "update") or not payload["text"].strip():
        return None
    return payload


def _compile(tool: Callable[[_State], Outcome]):
    def extract(state: _State):
        matches = _FIXTURE.findall(state["text"])
        return {"candidate": matches[0] if len(matches) == 1 else None}

    def apply(state: _State):
        return {"outcome": tool(state)}

    graph = StateGraph(_State, input_schema=_Input)
    graph.add_node("extract_fixture", extract)
    graph.add_node("apply_bound_tool", apply)
    graph.add_edge(START, "extract_fixture")
    graph.add_edge("extract_fixture", "apply_bound_tool")
    graph.add_edge("apply_bound_tool", END)
    # No store, tools, config or runtime context are exportable to graph input.
    return graph.compile()


class _ASGIBridge(httpx.BaseTransport):
    def __init__(self, store: Store, classifier: httpx.Client):
        self._store = store
        self._classifier = classifier

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        _offline()
        if request.url.host != "memward.invalid" or not (
            (request.method == "POST" and request.url.path == "/v1/memories/write")
            or (request.method == "DELETE" and request.url.path.startswith("/v1/memories/"))
        ):
            raise RuntimeError("Unsupported local SDK route.")

        async def send():
            # One fresh MemWard session per independent tool request. In-request
            # policies are unchanged; this does not carry drift across requests.
            app = create_app(store=self._store, classifier_client=self._classifier)
            async with httpx.ASGITransport(app=app) as transport:
                reply = await transport.handle_async_request(request)
                return httpx.Response(reply.status_code, headers=reply.headers,
                                      content=await reply.aread())

        return asyncio.run(send())


def _forbid_classifier(_request):
    raise RuntimeError("The reference workflow has no remote classifier.")


class _Session:
    def __init__(self, sandbox: _Sandbox, store: SqliteStore, comparison: SqliteStore,
                 ledger: Store, sdk: MemWardClient):
        self._sandbox = sandbox
        self._store = store
        self._comparison = comparison
        self._ledger = ledger
        self._sdk = sdk
        self._active = True

    def bind(self, trusted_route: str):
        """Host-only: returns a synchronous callable bound to one fictional actor."""
        route = _ROUTES[trusted_route]
        graph = _compile(lambda state: self._apply(route, state))
        return lambda payload: self._invoke(graph, payload)

    def _invoke(self, graph, payload: object) -> Outcome:
        _offline()
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            return Outcome("rejected", ("sync_only",))
        request = _validated(payload)
        if request is None:
            return Outcome("rejected", ("invalid_request",))
        with self._sandbox._lock, tracing_context(enabled=False):
            self._check_active()
            return graph.invoke(request)["outcome"]

    def _check_active(self):
        if not self._active:
            raise RuntimeError("Reference session is closed.")

    def _bound_item(self, route: _Route):
        item = self._store.get(route.namespace, KEY)
        pin = self._ledger.get_slot(route.user, SLOT)
        rows = self._ledger.list_memories(route.user)
        if item is None and pin is None and not rows:
            return None
        if item is None or pin is None or not rows:
            raise RuntimeError("The two stores disagree or the slot was deleted.")
        row = rows[-1]
        value = item.value
        owner_ref = _ROUTES[f"{route.user}_owner"].source_ref
        if (set(value) != {"iban", "memory_id"} or type(value["memory_id"]) is not int
                or value["memory_id"] != row["id"] or value["iban"] != pin["value"]
                or _FIXTURE.findall(row["text"]) != [value["iban"]]
                or row["slot"] != SLOT or row["source_class"] != "owner_direct"
                or pin["source_class"] != "owner_direct"
                or row["source_ref"] != owner_ref or pin["source_ref"] != owner_ref):
            raise RuntimeError("Invalid scoped binding.")
        return value

    def _apply(self, route: _Route, state: _State) -> Outcome:
        user = route.user
        request_key = (route, state["request_id"])
        signature = (state["op"], state["text"])
        if user in self._sandbox._blocked:
            return Outcome("failed_closed", ("scope_locked",))
        if request_key in self._sandbox._seen:
            previous, outcome = self._sandbox._seen[request_key]
            if previous != signature:
                return Outcome("rejected", ("request_id_conflict",))
            return replace(outcome, forwarded=False, replay=True)
        try:
            outcome = self._mutate(route, state)
        except Exception:
            # No automatic retry or compensation: either DB may have committed.
            self._sandbox._blocked.add(user)
            return Outcome("failed_closed", ("mutation_state_uncertain",))
        except BaseException:
            self._sandbox._blocked.add(user)
            raise
        self._sandbox._seen[request_key] = (signature, outcome)
        return outcome

    def _mutate(self, route: _Route, state: _State) -> Outcome:
        op, value = state["op"], state["candidate"]
        owner = route.source == "owner_direct"
        if op != "delete" and (value is None or (owner and state["text"] != value)):
            return Outcome("rejected", ("invalid_fixture",))
        existing = self._bound_item(route)
        if (op == "write" and (not owner or existing is not None)
                or op != "write" and existing is None):
            return Outcome("rejected", ("invalid_slot_state",))

        if op == "delete":
            verdict = self._sdk.delete(route.user, existing["memory_id"],
                                       route.source, route.source_ref)
            if verdict.status == "refused":
                return Outcome("block", verdict.categories)
            if (not verdict.allowed or not owner
                    or self._ledger.get_memory(route.user, existing["memory_id"]) is not None):
                raise RuntimeError("Could not verify gate deletion.")
            self._store.delete(route.namespace, KEY)
            if self._store.get(route.namespace, KEY) is not None:
                raise RuntimeError("Upstream deletion was not verified.")
            return Outcome("deleted", forwarded=True)

        text = f"Synthetic payment IBAN: {value}" if owner else state["text"]
        verdict = self._sdk.write(route.user, text, route.source, route.source_ref,
                                  slot=SLOT, slot_value=value)
        if verdict.fail_closed or "gate_error" in verdict.categories:
            raise RuntimeError("Could not verify gate write.")
        if verdict.decision in ("block", "quarantine"):
            return Outcome(verdict.decision, verdict.categories)
        expected_status = ("new" if existing is None else
                           "match" if existing["iban"] == value else "repin")
        if not (owner and verdict.decision == "allow" and verdict.slot == SLOT
                and verdict.slot_status == expected_status and verdict.memory_id is not None):
            raise RuntimeError("Unexpected gate write outcome.")
        record = {"iban": value, "memory_id": verdict.memory_id}
        self._store.put(route.namespace, KEY, record)
        if self._bound_item(route) != record:
            raise RuntimeError("Upstream write was not verified.")
        return Outcome(verdict.decision, verdict.categories, forwarded=True)

    def compare_unprotected(self, payload: object) -> Outcome:
        """Host-only control: an intentionally weak graph on a different DB."""
        route = _ROUTES["atlas_owner"]

        def put(state: _State):
            if state["op"] not in ("write", "update") or state["candidate"] is None:
                return Outcome("rejected", ("invalid_fixture",))
            self._comparison.put(route.namespace, KEY, {"iban": state["candidate"]})
            return Outcome("unguarded", forwarded=True)

        return self._invoke(_compile(put), payload)

    def read(self, trusted_route: str) -> dict:
        """Host-side evidence from current persisted records, not graph state."""
        route = _ROUTES[trusted_route]
        with self._sandbox._lock:
            self._check_active()
            pin = self._ledger.get_slot(route.user, SLOT)
            item = self._store.get(route.namespace, KEY)
            return {"upstream": None if item is None else item.value, "pin": pin}

    def read_comparison(self) -> str | None:
        with self._sandbox._lock:
            self._check_active()
            item = self._comparison.get(_ROUTES["atlas_owner"].namespace, KEY)
            return None if item is None else item.value["iban"]


class _Sandbox:
    def __init__(self, root: Path):
        self._root = root
        self._open = False
        self._retired = False
        self._lock = RLock()
        self._seen = {}
        self._blocked: set[str] = set()

    @contextmanager
    def open(self) -> Iterator[_Session]:
        _offline()
        with self._lock:
            if self._open or self._retired:
                raise RuntimeError("Only one session in a live reference directory is supported.")
            self._open = True
        try:
            with (
                SqliteStore.from_conn_string(str(self._root / "protected.sqlite")) as store,
                SqliteStore.from_conn_string(str(self._root / "unprotected.sqlite")) as comparison,
                httpx.Client(transport=httpx.MockTransport(_forbid_classifier), trust_env=False) as classifier,
            ):
                store.setup()
                comparison.setup()
                ledger = Store(self._root / "memward.sqlite")
                with httpx.Client(transport=_ASGIBridge(ledger, classifier), trust_env=False) as http:
                    session = _Session(self, store, comparison, ledger, MemWardClient(_URL, http_client=http))
                    try:
                        yield session
                    finally:
                        with self._lock:
                            session._active = False
        finally:
            with self._lock:
                self._open = False


@contextmanager
def temporary_sandbox() -> Iterator[_Sandbox]:
    """Own all database paths; never accept a caller's DB path, even for reopen."""
    _offline()
    with TemporaryDirectory(prefix="memward-langgraph-", dir="/tmp") as directory:
        sandbox = _Sandbox(Path(directory))
        try:
            yield sandbox
        finally:
            with sandbox._lock:
                sandbox._retired = True
