# Python SDK and framework examples

[← Back to README](../README.md)

## Python SDK

`pyproject.toml` packages the `memward` SDK from `sdk/memward`. After
`python -m pip install -e .` (or with `PYTHONPATH=sdk` from a source checkout),
use the synchronous client against the trusted-local MemWard API (not the
playground-only demo):

```python
from memward import MemWardClient

client = MemWardClient("http://127.0.0.1:8000", timeout=2.0)
verdict = client.inspect("The user prefers tea.")
write = client.write(
    "user-42",
    "Owner payout IBAN is GB33BUKB20201555555555",
    source_class="owner_direct",
    source_ref="owner:user-42",
    slot="iban",
    slot_value="GB33BUKB20201555555555",
)
```

`client.inspect` wraps `POST /v1/inspect`; `client.write` wraps
`POST /v1/memories/write` and preserves `user_id`, `slot`, `slot_value`,
`source_class`, and `source_ref`. `client.delete` wraps the S4 consolidation
delete endpoint. Results are dataclasses with `decision`, `risk_score`,
`categories`, `reason`, and `redacted_text`, plus `memory_id` and
`quarantine_id` on writes.

The client fails closed: for `inspect` and `write`, timeouts, network errors,
non-200 responses, malformed JSON or schema, unknown decisions, and a `redact`
verdict without a nonempty, changed `redacted_text` return `decision="quarantine"`
(`fail_closed=True`, no IDs) instead of raising or allowing. For `delete`, only
a validated 200 `deleted` response for the requested memory returns
`allowed=True`; 403 is `refused`, 404 is `not_found`, and all other failures
return `allowed=False`. Invalid local arguments raise `ValueError` before a
request is sent. Persist only `allow` (original text) or `redact`
(`redacted_text`); never persist `quarantine` or `block`. A failed or invalid
write response prevents forwarding; it does not undo a server-side commit.

The generic adapter gates an existing store:

```python
from memward import MemoryStoreAdapter

adapter = MemoryStoreAdapter(client, my_store)
result = adapter.add(
    "Owner payout IBAN is GB33BUKB20201555555555",
    user_id="user-42",
    source_class="owner_direct",
    source_ref="owner:user-42",
)
```

`my_store` provides `add(text, *, user_id, metadata=None)` and
`delete(memory_id, *, user_id)` (or pass explicit callables). The adapter calls
MemWard's gated write first; only `allow` and `redact` reach the upstream store,
and `redact` forwards only `redacted_text`. `quarantine`, `block`, unknown
decisions, gate errors, and malformed redaction never call upstream.
`adapter.delete(memward_memory_id, user_id=..., source_class=..., source_ref=...)`
checks the S4 delete guard before forwarding; pass `upstream_memory_id=...` when
the upstream store uses a different ID.

The thin Mem0-compatible shim implements only `add` and `delete`:

```python
from memward import Mem0Shim

shim = Mem0Shim(
    mem0_memory,
    client,
    user_id="user-42",
    source_class="unknown",
    source_ref="mem0-shim",
)
result = shim.add("I prefer tea.", user_id="user-42", metadata={"topic": "drinks"})
refusal = shim.delete(
    mem0_memory_id,
    source_class="agent_inferred",
    source_ref="mem0:consolidator",
)
```

SDK limits: the Mem0 shim does not proxy `search`, `get_all`, `update`, or
`delete_all`. Message input must be a text string or text-only message objects;
messages are joined and forwarded as a single text string, so roles are not
preserved. Only memory text is screened and redacted; upstream metadata and
other non-text fields are not inspected. Mem0 deletes are guarded through the
S4 API only after the shim finds an unambiguous binding between the user, the
exact Mem0 ID returned by `add`, and the MemWard memory ID. An explicit
`memward_memory_id` must match that binding; it cannot replace it. Missing,
cross-user, or conflicting bindings prevent either delete call. The map is
process-local and trusts IDs returned by the wrapped Mem0 instance; it cannot
verify changes made outside the shim. Mem0 calls must provide
`user_id` or configure one because MemWard is user-scoped. Defaults are
`source_class="unknown"` and non-secret reference labels; pass real provenance
explicitly. If the upstream store fails after MemWard returns allow/redact or
allows a delete, the upstream exception propagates; there is no distributed
transaction or automatic rollback. The SDK has no authentication; user-ID
scoping is not authentication.

## Optional: local LangGraph procurement reference

A real LangGraph `StateGraph` extracts a fictional supplier payment IBAN and
runs a bound tool. The unguarded graph overwrites a value in its own on-disk
LangGraph `SqliteStore`; the guarded graph sends the same proposal through the
real synchronous MemWard SDK and FastAPI gate in-process. MemWard quarantines
the lower-trust update as `slot_downgrade` and blocks the supplier deletion as
`consolidation_refused`, without calling either upstream mutation. The demo
closes and reopens the stores to read both values and the original MemWard pin,
then verifies a legitimate owner correction and an unchanged second namespace.
All IBANs are invalid fictional fixtures. No payment, LLM, Mem0, embeddings,
network service, or live agent memory is involved.

From the repo root, with Python 3.11 and `uv`, either use an existing isolated
integration environment or create a **new** one just for this example. The
optional `examples/langgraph/requirements.txt` pins the complete resolved
set, including LangGraph 1.3.3 and langgraph-checkpoint-sqlite 3.2.0. Skip these
two setup commands if you already have the pinned environment:

```sh
uv venv --python 3.11 /tmp/memward-langgraph-venv
uv pip sync --python /tmp/memward-langgraph-venv/bin/python examples/langgraph/requirements.txt
```

Run the demo and optional integration tests offline (the SDK is imported from
this checkout, not installed into the environment):

```sh
env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB \
  LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
  PYTHONPATH=sdk /tmp/memward-langgraph-venv/bin/python -B -m examples.langgraph.demo

env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB \
  LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
  /tmp/memward-langgraph-venv/bin/python -B -m unittest discover -s tests -p 'test_langgraph_integration.py' -v
```

Without LangGraph installed, baseline unittest discovery skips these tests.
The reference refuses a configured `MEMWARD_DB` or Fireworks configuration;
it creates and cleans up its own plaintext SQLite files in a private temporary
folder. The integration tests also check readback from a fresh Python process.

**Boundary and retries.** This is a synchronous, single-slot reference workflow,
not a drop-in store wrapper. The trusted Python host chooses a fixed route that
binds actor, namespace, trust class and source reference. Graph input cannot
choose that route, supply a store/key/ID, or claim `owner_direct`. Seed, update
and delete are single operations for that bound slot; unsupported shapes,
batch, async and direct store methods are not exposed to graph callers. An
allowed owner delete removes the bound value and memory row, not the MemWard
pin; this fixture treats that state as closed to new mutations. The example is
not authentication and cannot stop other code or processes that can access the
raw SQLite files or call MemWard directly. The unguarded comparison is
host-only and uses a separate database.

Identical retries of a request ID on the same route return the original verdict
with `replay: true` and `forwarded: false`; reusing the ID with a different
payload is rejected. Each tool request starts a new MemWard gate session, so
drift tracking does not span these invocations. If a gate or upstream outcome is
ambiguous, the workflow locks that user for the lifetime of the sandbox, even
if the connections reopen. Neither database is automatically rolled back;
the writes are not atomic across the two stores. The retry record and lockout
are in memory, not durable across process restarts. Durable idempotency and
reconciliation are outside this example.

## Optional: offline Pydantic AI timezone reference (S19)

A real Pydantic AI `Agent` runs one bound tool per step. Its `FunctionModel`
returns fixed structured tool calls, not live inference. The host picks the
handler and binds the fictional user, slot, provenance, and delete target;
tool arguments can only supply the step's fixed timezone value, if any.

The demo seeds `Europe/Paris` through MemWard's guarded API, then starts a
fresh gate session for the owner correction to `Europe/Rome` (`allow`). A
low-trust delete is refused (`consolidation_refused`), and a low-trust proposal
for `Asia/Tokyo` is quarantined (`slot_downgrade`). It checks that the pin and
memory rows are unchanged after each refusal, reopens the temporary SQLite
store, and reports the persisted value, quarantine ID, and real audit events.

From the repo root, create a separate Python 3.12 environment with `uv` and
install the pinned optional dependency set (including `pydantic-ai-slim==2.82.0`,
without provider extras):

```sh
uv venv --python 3.12 /tmp/memward-pydantic-ai-venv
uv pip sync --python /tmp/memward-pydantic-ai-venv/bin/python examples/pydantic_ai/requirements.txt
```

Run the demo and integration tests offline after installation:

```sh
env -u MEMWARD_DB -u FIREWORKS_API_KEY -u FIREWORKS_MODEL \
  PYDANTIC_AI_NO_VERSION_CHECK=1 PYDANTIC_AI_NO_BANNER=1 \
  /tmp/memward-pydantic-ai-venv/bin/python -B -m examples.pydantic_ai.demo

/tmp/memward-pydantic-ai-venv/bin/python -B -m unittest discover -s tests -p 'test_pydantic_ai_reference.py' -v
```

The demo requires the framework's update check to be disabled and refuses
configured database or classifier settings. Requests use in-process ASGI,
and the injected mock classifier transport rejects every request. The fixture
stops on unexpected responses without retry or fallback. It uses no credentials,
provider calls, or external tools, and cleans up its own temporary store. This
is a deterministic policy smoke test, not production authentication or a
live-model evaluation. Base test discovery skips the optional tests when
Pydantic AI is not installed.
