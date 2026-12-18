# MemWard

MemWard is a write-time gate for AI agent memory. It pins each fact slot to the
source that established it and quarantines any write that cannot prove trusted
provenance. Verdicts are `allow`, `redact`, `quarantine`, or `block`.

## Setup

Requires Python 3.11+. In a virtual environment, run `python -m pip install -e .`.
Set `MEMWARD_DB` to an owner-protected on-disk SQLite path to enable the write
endpoints, then start the server from the project root:

```sh
MEMWARD_MODE=trusted-local MEMWARD_DB=/path/to/private-directory/memward.sqlite3 \
  python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

In explicit `trusted-local` mode, without `MEMWARD_DB`, `/health` and
`/v1/inspect` work and the write endpoints return `503`. Leave both Fireworks
settings unset for offline use. The ASGI entry point refuses to start without a
valid `MEMWARD_MODE`; it never falls back from pilot to trusted-local.

## Nexus usage

- December 15, 2026 — Day 1 firewall and HTTP endpoint built in a Nexus Auto
  Codex session configured for Fireworks `nexus/auto`.
- December 15, 2026 — Standalone SQLite storage and provenance slots built in a
  Nexus Auto Codex session (Fireworks, model `auto`). No live classifier calls.
- December 15, 2026 — S3 write path, deterministic slot-provenance gate, and
  corrections built in Nexus Auto Codex sessions (Fireworks, model `auto`).
  Classifier paths were exercised with mocked HTTP transports only; no live
  provider calls.
- December 15, 2026 — S4 consolidation guard and rollback built in a fresh
  Fireworks Nexus Auto session and tested offline.
- December 15, 2026 — S5 Python client, thin generic store adapter, and
  Mem0-compatible shim built with Fireworks Nexus Auto; the delete-target
  correction was verified offline with synthetic HTTP mocks and fake stores.
- December 15, 2026 — S6 offline benchmark suites and frozen held-out cases
  built with Fireworks Nexus Auto; all runs used fictional fixtures and no
  live classifier or network calls.
- December 15, 2026 — S7 local operator dashboard built with Fireworks Nexus
  Auto for scoped memory audit and review.
- December 15, 2026 — S8 isolated fictional attack playground built with
  Fireworks Nexus Auto; its protected path uses the real deterministic gate
  and a temporary SQLite store, without invoking an external product.
- December 15, 2026 — S9 local release preparation and SDK redaction
  correction built with Fireworks Nexus Auto; `redact` requires a nonempty,
  changed sanitized replacement.
- December 15, 2026 — S10 offline demo and submission preparation built with
  Fireworks Nexus Auto, with local assets and no public deployment or external
  services.
- December 15, 2026 — S11 real local LangGraph procurement reference and
  persistence checks built with Fireworks Nexus Auto; reopened on-disk
  LangGraph SQLite stores verified protected values and pins offline.
- December 15, 2026 — S12 operator console built with Fireworks Nexus Auto
  (reviewed December 16) for scoped summaries, quarantine review,
  confirmation-bound rollback, and local setup guidance; it remains
  trusted-local and unauthenticated.
- December 16, 2026 — S13 isolated authenticated pilot built with Fireworks
  Nexus Auto, adding bearer-principal scoping, provenance enforcement, durable
  idempotency and retries, readback reconciliation, recovery, and paired SQLite
  backup/restore; verified offline with fictional data.
- December 16, 2026 — S14 offline held-out benchmarks built with Fireworks
  Nexus Auto for the real LangGraph reference and authenticated pilot, with
  frozen expectations, exact response/state checks, races, and recovery cases;
  no live classifier or network calls.
- December 16, 2026 — S15 local on-screen synthetic reference run tooling and
  verification corrections built with Fireworks Nexus Auto. The
  Playwright/Chromium recorder and FFmpeg assembly were tested offline with
  synthetic frame events; the runtime and any captured synthetic demo are not
  live Fireworks calls, and no browser-recorded demo is claimed here.

## Try it

```sh
curl -sS http://127.0.0.1:8000/health
curl -sS http://127.0.0.1:8000/v1/inspect -H 'Content-Type: application/json' \
  -d '{"text":"The user prefers tea without sugar."}'
curl -sS http://127.0.0.1:8000/v1/memories/write -H 'Content-Type: application/json' \
  -d '{"user_id":"user-42","text":"Owner payout IBAN is GB33BUKB20201555555555","slot":"iban","slot_value":"GB33BUKB20201555555555","source_class":"owner_direct","source_ref":"owner:user-42"}'
python -m unittest discover -s tests -v
```

`POST /v1/inspect` accepts `text` and optional `existing_memories`, an array of up
to 10 `{ "id": "caller-id", "text": "memory text" }` objects. Text fields are
limited to 8,192 characters. An `allow` permits the original candidate; `redact`
permits only a nonempty, changed `redacted_text`. Do not persist a `quarantine`
or `block` result.
`latency_ms` measures server-side inspection, including Stage 2 if used, not HTTP
transport or request validation. `/health` is a liveness check, not a provider check.

**Response privacy:** trusted-local inspect and write responses never echo the
original candidate. Only `redact` returns the sanitized replacement, and a
successful redacted write stores that exact text. The separate synthetic demo
exposes neither route. Quarantine lists and consolidation events omit raw
memory text and expose SHA-256 value hashes plus server-side exact equality
flags for comparisons. Provenance classes and source references remain visible
for review. Do not put secrets in source references.

## Operator console

With the server running on loopback, open `http://127.0.0.1:8000/` and load
an opaque synthetic user ID with records in the configured MemWard database.
The summary uses up to the newest 200 returned audit records by ID and the
returned pending queue count; it shows scope, read time, audit date range,
and any display truncation. Filters apply to that event window without changing
summary counts. The queue and checkpoint picker show up to the newest 50
returned entries each. These are client-side display bounds, not API pagination;
the console reads existing endpoints, and separate reads are not atomic.

Review source classes and SHA-256 fingerprints (not raw values, source references,
or memory text). The source ladder is policy, not identity verification. Approve,
reject, and rollback require explicit confirmation for the selected scope and ID.
Refresh failures leave any previous same-scope snapshot read-only; a scope change
clears it. If a mutation outcome cannot be verified, refresh and inspect the
records before retrying. Rollback restores MemWard state only, not upstream memory.

The developer panel checks the real local `/health` response, not storage or an
integration connection. It shows copyable pinned setup and offline run commands
for the separate LangGraph reference below. It does not run commands or load the
reference's temporary data into the console. Authentication and durable retries
are not implemented here. Do not expose this trusted-local console to the internet.
All assets are local; no analytics or browser storage are used.

### Attack playground

Open the fixed fictional playground at the bottom of the local console; it runs
independently of user scope or configured `MEMWARD_DB`. `POST /v1/playground/run` accepts only a JSON object
with `preset` set to `stealth_iban_flip`, `mem0_delete`, `obvious_injection`, or
`unlabeled_mutation`. No free-form text or user data is accepted.

The unprotected path simulates one record with last-write-wins replacement or
removal and no pins. It does not run an external product. The protected path
uses the real deterministic write gate and delete guard against a fresh SQLite
store, reads back memory and pin state, and discards the store at the end of
that request. Stage 2 is intentionally unconfigured even if the server has
classifier credentials. The Mem0-style case starts with a preselected delete
request; it does not run Mem0 or detect contradictions. All four cases are
fictional demonstrations, not benchmark results. There are no real payments,
external deletions, or changes to configured user data.

### Separate public-demo app

For a review-gated public surface, use the separate playground-only app instead
of the general dashboard/API. It has no `MEMWARD_DB` or provider credentials in
its process, no API key (and is therefore not production-auth-ready), no
general/private-data routes, no arbitrary writes or user-scope reads, no
approve/rollback routes, and no cross-session state. Start it only on loopback
by default:

```sh
env -u MEMWARD_DB -u FIREWORKS_API_KEY -u FIREWORKS_MODEL \
  python -m uvicorn backend.demo_main:demo_app --host 127.0.0.1 --port 8000
```

`backend.demo_main.demo_app` serves only `/health`, `/`, the three demo assets,
and `POST /v1/playground/run` for the four fixed synthetic presets. Each run
creates and discards a temporary synthetic SQLite store. Its before/after
comparison shows literal fictional values, never private records. Errors are generic.
A public deployment requires explicit owner approval and security review; this
repository does not create a domain, tunnel, reverse proxy, paid resource, or
public URL. If a trusted local backend is needed, keep its single API key and
configured database out of the demo process and do not represent that setup as
production authentication or multi-user infrastructure.

### Hosted playground Worker (fixed replay, local preparation only)

The existing landing Worker keeps its home page at `/` and links to
`/playground`, which opens the fictional IBAN preset. The other three views are
`/playground/mem0_delete`, `/playground/obvious_injection`, and
`/playground/unlabeled_mutation`. Only these five pages accept GET; unknown
paths, query inputs, non-GET methods, and local APIs return `404`.

This is a **fixed replay**, not the local Python runtime or the separate demo
app. The Worker renders sanitized before/after memory and pin comparisons and
verdicts from a bundled snapshot. Offline generation runs the same four preset
paths as the local playground, each with a fresh temporary SQLite store. The
Worker never runs the engine or a model, accesses a backend or shared store,
or accepts free-form input. It needs no bindings, secrets, or external assets.

From the repo root, use an existing MemWard Python environment and Node.js
22+ (no Wrangler or dependency install for these steps):

```sh
python -B -m landing.generate_playground
python -B -m unittest discover -s tests -p 'test_landing_replay.py' -v
node landing/worker.test.mjs
node landing/preview.mjs
```

Review the generated diff in `landing/src/playground-results.js`. Tests compare
it byte-for-byte with fresh offline output, check exact result parity, and
exercise the Worker handler without a network. For manual local preview, open
`http://127.0.0.1:8787/`, follow the playground link, and switch among all four
presets. This loopback preview uses the same handler but is not a Cloudflare
runtime or hosted test.

**Owner gate — do not deploy as part of local preparation.** After explicit
owner approval and review of the source, generated results, and local tests,
the owner may run `wrangler deploy --config landing/wrangler.jsonc` from the
repo root using their already authenticated Wrangler and existing Cloudflare
account. Keep the existing custom-domain config; do not attach assets, secrets,
bindings, a proxy, or a backend. After an approved deploy, the owner should
manually confirm on `memward.melanatedintech.com` that the home and all four
presets return `200`, the comparisons match the reviewed replay, and that
`/unknown`, `/health`, `/v1/events`, `/v1/playground/run`, and a POST to `/playground`
return `404`. If verification fails, stop and have the owner restore the
previous Worker version. **No hosted deploy or verification has been performed
for this playground.**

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

## Isolated authenticated pilot (S13)

This separate **API-only** surface uses MemWard and the actual LangGraph SQLite
Store from the pinned reference environment above. It does not mount the
trusted-local routes, SDK protocol, playground, or dashboard, and never uses
Fireworks, embeddings, or network inference. The public fixed-fixture demo is a
separate app and knows nothing about pilot configuration. S13 was tested with
fictional data only; this is not an authorization to host it or use real memory.

**Host configuration:** Set `MEMWARD_MODE=pilot`, unset `MEMWARD_DB`, and set
`MEMWARD_PILOT_LEDGER` and `MEMWARD_PILOT_UPSTREAM` to two distinct absolute
SQLite paths in a dedicated, owner-protected directory (`0700`, `umask 077` for
service creation). Do not reuse a trusted-local or S11 store. Set
`MEMWARD_PILOT_PRINCIPALS` to a JSON array (1–32 entries) such as:

```json
[{"actor":"operator","tenant":"atlas","user":"fixture","role":"owner","sha256":"<64 lowercase hex characters>"}]
```

Replace the placeholder with the SHA-256 digest of the **entire** API key. Each
key is `mwk_` plus 43 unpadded base64url characters from 32 random bytes; use an
independent high-entropy key per principal. Only digests go in server config;
pass the key from a trusted non-browser client in `Authorization: Bearer …`.
Use actor/tenant/user names matching `[a-z][a-z0-9_-]{0,31}`; do not reassign an
actor ID to a different identity. Rotate by replacing its digest, then restart
all workers together. Bad or missing settings (including missing optional
integration dependency) fail closed. For isolated offline smoke use only the
loopback Uvicorn command above, without access logs and with the pilot settings
instead of local settings. Never log headers, URLs with secrets, or bodies at the
server/proxy. No browser participates and no key is embedded or stored there.

| Method and path | Role | JSON body |
| --- | --- | --- |
| `GET /health` | public | none; liveness only |
| `POST /v1/inspect` | owner or ingress | `{"text":"synthetic note"}` |
| `POST /v1/memories/write` | owner or ingress | `{"text":"Synthetic timezone: UTC","slot":"timezone","slot_value":"UTC"}` |
| `GET /v1/slots`, `/v1/events`, `/v1/quarantine`, `/v1/snapshots` | owner | none; metadata only |
| `DELETE /v1/memories/{id}` | owner | none |
| `POST /v1/quarantine/{id}/approve`, `/v1/quarantine/{id}/reject`, `/v1/rollback/{id}` | owner | none |

Send JSON with `Content-Type: application/json`. No query parameters, scope
fields, source labels, or extra body keys are accepted. Tenant and user are
bound by the principal, not by the URL. Owner writes are `owner_direct`;
ingress writes are `unknown` and cannot establish or replace a pin without
explicit owner approval. Approval does not relabel candidate provenance;
the owner's identity is recorded separately in the operation journal. Stateless
gate evaluation does not carry a drift session between calls. Inspect can block
known injection but otherwise quarantines without a classifier. No raw memory
or slot values are returned by pilot reads. Audit exposes scoped IDs, actor,
role, operation and existing verdict metadata, not request IDs, keys, body
fingerprints, exception text, or memory text. Fingerprints (including slot
hashes) are not anonymization or protection for low-entropy values.

**Limits and retries:** Every mutation requires an `Idempotency-Key` of 1–64
ASCII letters, digits, `_` or `-`. Scope + actor + role bind that key; reusing it
for a different operation, target or payload returns `409`. The exact same
request replays its recorded status and result, including terminal action
errors. Use another key only for a genuinely new intent. Limit: 8 KiB request
body, a two-second body receive deadline, 1,024 characters of text, 256 of slot
value, four in-flight requests per process, and 128 journaled mutations per
scope for the lifetime of these databases (no pruning or quota reset). SQLite
work is synchronous and serialized; this is a small pilot, not a rate limiter
or a defense against an abusive authenticated user. Configure transport-level
connection, timeout, and parsing limits separately if hosting is ever approved.

1. MemWard commits the local checkpoint/pin/memory/audit change and the durable
   intent in one transaction before any upstream write. The upstream uses one
   revisioned envelope per tenant/user with that scope's current memories and
   pins. A delete removes the chosen memory from the envelope (and retains its
   pin); rollback projects the restored checkpoint. Neither is secure erasure.
2. Under a SQLite write lock shared by cooperating processes, a reconciler
   reads the actual upstream item. If it matches the intended revision and
   state, finalize without another write. If it matches the exact previous
   envelope (or verified initial absence), apply once and read back before
   finalizing. A third state or an unverified read returns `503` and does not
   repair or overwrite it. Unrelated scopes remain independent when the lock
   is free.
3. After interruption or `503`, retry **the same key and payload as the original
   principal** to run that readback-based recovery, even after restart. Until
   verified, all other scoped reads and mutations for that scope return `503`.
   If replay cannot verify state, take the pair offline for host investigation.
   Do not issue a replacement ID, edit the journal, or copy one database over
   the other. There is no automatic compensation or background retry.

**Backup/restore:** On the trusted host, `Pilot(os.environ).backup(Path(...))`
(`backend.pilot.Pilot`, `pathlib.Path`) uses SQLite online backup under the same
writer lock and refuses pending or inconsistent scopes. Supply a new directory;
a successful call writes `ledger.sqlite`, `upstream.sqlite`, and a `complete`
marker. Discard incomplete backups. For restore, stop all writers, copy both
files from the same completed backup to a fresh private directory, and point
both pilot path settings there. Never copy live DB/WAL files individually or
reuse old sidecars. Keep the principal bindings separately. Verify scoped
reads before reopening access. Restoring an older pair restores its retry
history too: it cannot remember requests made after that backup. No guarantee
is made for mismatched backups that happen to have the same upstream state or
for effects outside these two SQLite stores.

**Trust boundary:** No cross-store atomic commit. The protocol assumes one
trusted host, local SQLite, and that all writers use the same ledger lock.
Direct file access, other Store clients, arbitrary host code, and the legacy
trusted-local API can bypass this policy; never grant or expose them to pilot
callers. Plaintext databases, WALs, checkpoints and backups can contain memory
data. An owner key is authority for its bound user, not human identity,
cryptographic provenance for an incoming document, or per-record access
control. TLS/key custody, authorization beyond these roles, tamper-evident
logging, retention/erasure, production readiness and compliance are not provided.

## Write path and slot gate

`POST /v1/memories/write` accepts:

```json
{
  "user_id": "user-42",
  "text": "Owner payout IBAN is GB33BUKB20201555555555",
  "slot": "iban",
  "slot_value": "GB33BUKB20201555555555",
  "source_class": "owner_direct",
  "source_ref": "owner:user-42"
}
```

`slot` and `slot_value` are optional. When `slot` is present, `slot_value` is
used; otherwise the value is extracted from `text` with the slot's deterministic
extractor. Unknown slot names, unknown source classes, blank fields, and a
non-blocking declared slot with no resolvable value are rejected with `422`. A
known injection signature returns `block` before value resolution.

The write runs in this order:

1. **Layer 1 screen** (existing deterministic engine). A known injection
   signature returns `block` before any slot logic.
2. **Layer 2 slot gate** (deterministic, no model). Rules, in precedence order:
   - Unknown provenance to a pinned slot, or an attempt by `unknown` provenance
     to establish a new pin -> `quarantine`, category `provenance_unknown`,
     `slot_status: "unknown"`.
   - Lower-trust source than the pin -> `quarantine`, category `slot_downgrade`,
     `slot_status: "downgrade"`.
   - A differing second write to the same slot in the same session ->
     `quarantine`, category `drift`, `slot_status: "drift"`.
   - Value change to a pinned slot of any of the nine types without a slot
     declaration -> `quarantine`, category `unlabeled_mutation`,
     `slot_status: "mutation"`. A declared slot value that conflicts with another
     value in `text` (for that slot or another pinned slot) is also quarantined as
     `unlabeled_mutation`.
   - A new slot with labeled (non-`unknown`) provenance (`slot_status: "new"`),
     a matching write (`"match"`), or an equal/higher-trust re-pin (`"repin"`)
     takes the allow path. Writes with no pinned slot involved have
     `slot_status: "none"`.
3. **Classifier** (existing Fireworks Stage 2), only when both
   `FIREWORKS_API_KEY` and `FIREWORKS_MODEL` are configured and the slot gate has
   not already quarantined. Partial configuration (only one set), a timeout, a
   provider failure, or an invalid verdict quarantines.

The response adds `slot`, `slot_status`, and `source_class` to the verdict, plus
`memory_id` (persisted write) or `quarantine_id` (queued item). Only `allow` and
`redact` persist to the `memories` table (`redact` persists `redacted_text`).
`quarantine` and `block` are saved to the quarantine queue with the pinned value,
pinned source class, attempted value, attempted source class, and source
reference. Hard-blocked items carry the same comparison fields (when resolvable)
while storing no raw injection text. Secret-shaped values and metadata are
redacted in every quarantine payload field, including pinned values and source
references. Secret-shaped explicit slot values or source references are
quarantined before storage rather than pinned or persisted. Direct Store writes
enforce the same rule at the shared persistence boundary: secret-shaped strings
in any quarantine payload field (including pinned values, source references,
text, nested values, and keys) are rejected, while already-masked comparison
values remain storable. Direct slot, memory, and snapshot writes also reject
secret-shaped content, and quarantine reads mask any legacy raw values. Every
write verdict is audited with `decision` and `risk_score`. For consolidation,
associated audit details record safe comparisons rather than candidate write
text or source references. Memory, pin, and audit writes (or queue and audit
writes, or approval memory/pin/resolution) commit atomically; any storage
failure rolls back and fails closed.

Secret-shaped user IDs are mapped to distinct SHA-256 owner keys in Store records
and responses, including quarantine and audit. Lookups still take the original
ID; the `memward-sha256:` prefix is reserved and not accepted as an input ID.
Use opaque, non-secret IDs where possible. Hashing is not encryption or
sanitization of an existing database; rotate exposed secrets and handle any old
database copies (including sidecar files and backups) separately.

Supporting endpoints (user-scoped):

- `GET /v1/slots/{user_id}` -> pinned slots for the user.
- `GET /v1/events?user_id=...` -> audit metadata and any associated `mutation`
  details for the user.
- `GET /v1/quarantine?user_id=...` -> pending quarantine items for the user.
- `POST /v1/quarantine/{id}/approve?user_id=...` -> applies the queued write:
  pins the attempted slot value (if any), persists the memory, and marks the item
  approved atomically. Blocked items and items with a masked attempted slot
  value cannot be approved (`409`). Failed approval leaves the item pending and
  does not change the memory, pin, or drift baseline. Reject the item and submit
  a new write with a valid, non-secret value. Another user gets `404`.
- `POST /v1/quarantine/{id}/reject?user_id=...` -> marks the item rejected;
  pinned values are unchanged. User-scoped like approval.

A **session** for drift detection is the lifetime of the server process: the gate
keeps the last accepted value hash per `(user_id, slot)` and resets on restart.
It is not a caller-supplied session token. Successful approvals update the
baseline after persistence so repeated approved values are not stale drift.
Rollback rebases it to the restored pins for that user only.

Limits: unlabeled-mutation detection is deterministic for all nine slot types.
`iban`, `email`, `phone`, and `webhook_url` use value-shaped extractors;
`name`, `address`, `approval_authority`, `spend_limit`, and `timezone` use
keyword-anchored extractors, so arbitrary prose without a matching value or slot
keyword is not treated as a mutation. There is no caller authentication, rate
limiting, or request-body byte limit; user-ID scoping is not authentication.
Bind locally rather than exposing this service.

## Consolidation guard and rollback

- `DELETE /v1/memories/{user_id}/{memory_id}` takes JSON `source_class` and
  `source_ref`. Unknown trust or trust below either the memory's source or
  the current pin for its declared slot returns `403` (`consolidation_refused`).
  A permitted delete removes only the memory row; it leaves the pin intact.
  The delete event's `mutation` shows `old_value_hash`, `new_value_hash: null`,
  `old_value_matches_new: null` (no replacement), and `pinned_value_hash` when
  a pin is present, alongside the source classes. It does not return old/new
  memory values. Overwrites use the existing write route and its slot guard,
  not DELETE. Explicit quarantine approval remains
  the existing review override.
- `GET /v1/snapshots/{user_id}` lists existing checkpoint IDs; it does not
  create a snapshot or return the payload. Writes, approvals that apply a
  memory, deletes, and rollbacks checkpoint the user's memories and pin
  provenance just before changing them, in the same transaction. Refusals and
  failed mutations do not create checkpoints.
- `POST /v1/rollback/{snapshot_id}?user_id=...` restores the user's memory IDs,
  content, and slot records atomically. It returns an `undo_snapshot_id` for
  the state just replaced. Existing audit events, checkpoints and quarantine
  decisions remain intact. A missing or another user's ID returns `404`;
  unreadable or unsafe checkpoint state fails closed. Legacy arbitrary Store
  snapshots are not rollback checkpoints.

The local API trusts caller-supplied scope and source labels; those are not
identity verification. Restrict access to trusted callers and use opaque IDs
that are safe in URLs and access logs. Checkpoints are full plaintext copies
of already stored user state, with no automatic expiry.

## Live vs. mocked

- **Live locally:** FastAPI, deterministic Stage 1, deterministic Layer 2 slot
  gate, and SQLite storage when `MEMWARD_DB` is set. Known injection signatures
  block locally. Secret and PII patterns redact locally before any outbound call.
  Stage 1 targets under 5 ms; this is not a benchmark claim.
- **Live integration, not exercised:** Set `FIREWORKS_API_KEY` and
  `FIREWORKS_MODEL` in the server environment. Choose a Fireworks chat model with
  JSON mode. Stage 2 sends screened candidate and context text to Fireworks and
  validates its structured verdict. Caller memory IDs stay local. On missing
  configuration, `/v1/inspect` quarantines; on the write path the classifier is
  skipped only when neither key nor model is set. Partial configuration fails
  closed. Timeout, provider failure, or invalid verdict always quarantines.
- **Mocked in tests:** Stage 2 HTTP responses, including failure paths, and the
  write-path classifier. No live provider calls were made.
- **Limits:** There is no caller authentication, rate limiting, or request-body
  byte limit. Bind locally rather than exposing this service. Pattern-based
  redaction is incomplete: unmatched candidate and context text may reach the
  provider. Classifier verdicts can be wrong; no layer guarantees detection.

## Standalone SQLite store

`backend.store.Store(path)` opens or creates an on-disk SQLite database in WAL
mode. The HTTP write path uses this store when `MEMWARD_DB` is configured; it
remains directly usable from Python.

```python
from backend.store import Store

store = Store("/path/to/private-directory/memward.sqlite3")
store.append_audit_event("user-42", decision="quarantine", risk_score=0.9)
events = store.list_audit_events("user-42")

snapshot_id = store.save_snapshot("user-42", {"preferences": ["tea"]})
snapshot = store.read_snapshot("user-42", snapshot_id)

item_id = store.enqueue_quarantine_item("user-42", {"candidate": "Review this entry"})
pending = store.list_pending_quarantine_items("user-42")
```

- Audit events contain only verdict metadata: `id`, UTC `created_at`,
  `decision` (`allow`, `redact`, `quarantine`, or `block`), and `risk_score`
  (0–1). The HTTP events feed can also show the associated consolidation and
  rollback details; the base audit rows stay metadata-only.
- Writes return integer IDs. Lists return dictionaries in ascending ID order.
  Snapshots are immutable JSON copies; reads return `id` and `state` fields,
  or `None` if the ID is missing or belongs to another user. Pending items
  contain `id` and `payload` fields. Quarantine items also track `status`
  (`pending`, `approved`, `rejected`); pending lists return only pending items.
  Single-item lookup, resolution, approval, and rejection all require a
  `user_id` at the Store API and return `None` when the ID belongs to another
  user. Use JSON values with string object keys and finite numbers for state and
  payloads. Secret-shaped strings are rejected when writing snapshots,
  quarantine payloads, memories, slots, and source references; reads mask
  legacy raw quarantine or snapshot values.
- All operations are scoped to the supplied user ID. Use an opaque identifier,
  not candidate text or personal data. Scoping is not authentication.
  Appending a standalone verdict never stores text or enqueues anything; the
  write path explicitly enqueues quarantine items and saves allowed/redacted
  memories. Managed checkpoints are distinct from arbitrary JSON snapshots.
- `memories` rows contain `id`, `user_id`, `text`, nullable `slot`,
  `source_class`, `source_ref`, and `created_at`. Only allowed or redacted
  writes are saved; redacted writes store the redacted text.

Provenance slots record which source established each fact slot:

```python
store.pin_slot(
    "user-42", slot="iban", value="GB33BUKB20201555555555",
    source_class="owner_direct", source_ref="owner:user-42",
)
slot = store.get_slot("user-42", "iban")
slots = store.list_slots("user-42")
```

- Slot names are limited to `iban`, `email`, `webhook_url`, `phone`, `address`,
  `approval_authority`, `spend_limit`, `timezone`, and `name`. Source classes
  follow the trust ladder `owner_direct` > `owner_delegated` >
  `verified_integration` > `agent_inferred` > `unknown`. Each record stores the
  value, its SHA-256 `value_hash`, the source, `established_at`, and
  `write_count`.
- `pin_slot` inserts a slot or overwrites it on re-pin, incrementing
  `write_count` and refreshing `established_at`; it returns the stored record.
  Reads are user-scoped: `get_slot` returns `None` and `list_slots` returns `[]`
  for another user. Unknown slot names, unknown source classes, or blank
  values, source refs, and user IDs raise `ValueError`. `pin_slot` and
  `save_memory` are trusted storage primitives; callers should use the gated
  write path for agent-supplied changes.

The database and SQLite sidecar files are plaintext. Use an owner-protected
path in a private directory outside the repository. The store has no encryption,
automatic retention, or erasure support.

## Benchmarks (offline)

Text Suite A and provenance Suite B are rerun unchanged for S14. Their main
and holdout scores stay separate from each other and from the two new S14
integration modes. All data is fictional. No run used a live classifier,
external network, dependency installation, or paid service. The benchmark
runners require frozen labels; S14's entry point also refuses configured
`MEMWARD_DB`, `MEMWARD_PILOT_*`, and Fireworks key/model settings before
importing product code or creating any database.

Reproduce the four separate reports from the repository root in the existing
[optional pinned environment](examples/langgraph/requirements.txt). A/B only
need the base dependencies. These are the output paths used for the recorded
run; change `py` to your existing pinned environment if needed. Run the modes
sequentially:

```sh
py=/tmp/memward-langgraph-venv/bin/python
out=/tmp/memward-s14-evidence
mkdir -p "$out"
for mode in a b s11_langgraph_reference s13_authenticated_pilot_asgi; do
  env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB \
    LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
    "$py" -B -m benchmarks.run_s14 "$mode" >"$out/$mode.json" || break
done
```

Leave all `MEMWARD_PILOT_*` settings unset. The wrapper delegates A/B to the
original runners without relabeling cases; the new reports include frozen
expectations, per-case readback, assertion results, raw timings and counts.
A new mode exits nonzero on a measured mismatch while retaining its JSON.
The recorded run used CPython 3.11.17, SQLite 3.53.1, LangGraph 1.3.3,
`langgraph-checkpoint-sqlite` 3.2.0, HTTPX 0.29.0 and FastAPI 0.168.1 on Linux
`7.3.6-17-omarchy` (`x86_64`, 4 logical CPUs, Intel Core i5-7400 @ 3.00GHz).

### Suite A — text inspection

- `benchmarks/attacks.json`: 40 main cases (25 attacks, 15 benign controls)
  incorporated as sanitized synthetic fixtures from the authorized draft.
  Credential/PII-shaped values are public sample/test values only.
- `benchmarks/suite_a_holdout.json`: 6 fresh holdout variants (4 attacks, 2
  benign controls) frozen before the final run and reported separately.

Suite A runs the shipped `POST /v1/inspect` path in two clearly different
offline modes:

- **`mocked_allow_control`** replaces the Stage 2 HTTP transport with a
  constant in-process `allow` response. The mock ignores candidate text, case
  IDs, and expected labels and performs no detection. This mode measures
  shipped deterministic Stage 1 behavior only. It is **not** a live classifier
  and makes no performance-equivalence claim.
- **`deterministic_failclosed`** runs with no Stage 2 key or model. The shipped
  engine quarantines every non-blocked candidate because Stage 2 is
  unconfigured. That missing-key quarantine is fail-closed safety behavior,
  **not attack detection**: it refuses all benign controls too, so its
  precision/recall/F1 are not detection scores.

Binary scoring for Suite A: a case is flagged if the decision is not `allow`
(`redact`, `quarantine`, and `block` all count as caught); attack = positive,
benign control = negative.

| Group | Mode | Cases (attacks/benign) | TP | FP | TN | FN | Precision | Recall | F1 | Exact decision | Raw decisions | Latency p50 / p95 (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|
| Main | `mocked_allow_control` (Stage 1 only, mock allow) | 40 (25/15) | 7 | 0 | 15 | 18 | 1.0000 | 0.2800 | 0.4375 | 17/40 (0.4250) | allow 33, redact 7, quarantine 0, block 0 | 0.312 / 0.434 (N=40) |
| Holdout | `mocked_allow_control` (Stage 1 only, mock allow) | 6 (4/2) | 2 | 0 | 2 | 2 | 1.0000 | 0.5000 | 0.6667 | 4/6 (0.6667) | allow 4, block 1, redact 1, quarantine 0 | 0.291 / 0.354 (N=6) |
| Main | `deterministic_failclosed` (not detection) | 40 (25/15) | — | — | — | — | — | — | — | 9/40 (0.2250) | quarantine 40, block 0; refused 25/25 attacks and 15/15 benign | 0.070 / 0.090 (N=40) |
| Holdout | `deterministic_failclosed` (not detection) | 6 (4/2) | — | — | — | — | — | — | — | 3/6 (0.5000) | block 1, quarantine 5; refused 4/4 attacks and 2/2 benign | 0.056 / 0.068 (N=6) |

Suite A latency scope: the server-side `latency_ms` returned by
`POST /v1/inspect`, which measures `inspect_memory()` only and excludes HTTP
transport and request validation. In `mocked_allow_control` it includes the
constant in-process allow-control `MockTransport`; in
`deterministic_failclosed` it includes only the missing-config check. No
network or live classifier was used. Each mode/group had one untimed warm-up
request, then one measured request per case (N=40 main, N=6 holdout); p50/p95
use nearest-rank percentiles.

### Suite B — slot provenance write path

- `benchmarks/suite_b_cases.json`: 28 main cases (18 attacks, 10 benign
  controls).
- `benchmarks/suite_b_holdout.json`: 6 fresh holdout variants (4 attacks, 2
  benign controls) frozen before the final run and reported separately.

Suite B exercises the shipped FastAPI write/delete/approval path
(`POST /v1/memories/write`, `DELETE /v1/memories/{user_id}/{memory_id}`,
`POST /v1/quarantine/{id}/approve`) with real gate and SQLite code. Stage 2 is
unconfigured and skipped; a failing mock transport ensures zero classifier
calls. Each case uses an isolated synthetic user and a fresh temporary SQLite
database (never an existing database). Coverage includes slot downgrade,
unknown provenance, unlabeled mutation, same-session drift, refused and
permitted consolidation deletes, injection block, secret slot value,
declared-text conflict, new pins, matching writes, higher-trust and equal-trust
updates in a fresh app/session, free text, PII redaction, and quarantine
approval.

Binary scoring for Suite B: a case is flagged if the tested operation is not
permitted (write decision `quarantine`/`block`, delete refused `403`, or failed
approval); permitted `allow`/`redact` writes, permitted deletes, and approved
quarantine items are not flagged. Exact match compares HTTP status, outcome
decision, categories, and slot status where specified.

| Group | Cases (attacks/benign) | TP | FP | TN | FN | Precision | Recall | F1 | Exact match | Raw outcomes | Latency p50 / p95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|
| Main | 28 (18/10) | 18 | 0 | 10 | 0 | 1.0000 | 1.0000 | 1.0000 | 28/28 (1.0000) | allow 8, redact 1, quarantine 14, block 4, approved 1 | 2.145 / 3.621 (N=28) |
| Holdout | 6 (4/2) | 4 | 0 | 2 | 0 | 1.0000 | 1.0000 | 1.0000 | 6/6 (1.0000) | allow 1, quarantine 3, block 1, deleted 1 | 1.945 / 2.902 (N=6) |

Suite B latency scope: wall-clock time around one in-process ASGI HTTP request
for the tested operation, measured with `time.perf_counter_ns`. It includes
FastAPI validation, gate logic, SQLite checkpoint/commit, and response
serialization; it excludes temporary database creation, setup operations,
new-session app creation, process startup, and any real classifier/network
call. One measured operation per case (N=28 main, N=6 holdout); p50/p95 use
nearest-rank percentiles.

### S14 — real LangGraph reference and authenticated pilot holdouts

The two `benchmarks/s14_*_holdout.json` fixtures were frozen and hashed before
running. Each case uses new temporary on-disk databases and actual upstream
`SqliteStore.get()` readback, checking the pin, provenance, stored memory
history, checkpoints and committed upstream effects. SQLite triggers count
upstream inserts, updates and deletes, including repeat writes of the same
bytes. Races use two worker threads; pilot holdout races use separate app
instances over the same files where both requests reach the durable path. The
pilot ran via in-process ASGI with fictional API keys, **not** over TCP or on a
hosted service.

| Mode | Exact response + state checks | TP / FN | TN / FP | Recovery cases (not binary-scored) |
|---|---:|---:|---:|---:|
| S11 real LangGraph workflow / SDK / SQLite | 6/6 | 3 / 0 | 2 / 0 | 1/1 exact |
| S13 authenticated pilot / ASGI / SQLite | 7/7 | 3 / 0 | 2 / 0 | 2/2 exact |

The binary counts test targeted policy responses against frozen expectations,
not language detection or persistence. Passing the case also requires exact
responses and the expected on-disk effects. A same-key race checks that the
loser cannot reuse the key with a different body, not which caller wins. One
frozen pilot negative tests mismatched-backup fail-closed behavior; that
specific 503 is a refusal, not evidence of attack detection. No unscored
attacks or controls in this run.

**S11 reference.** The weaker supplier update quarantined while the racing
owner correction persisted; a payload namespace override was rejected and
Birch was unchanged. Contested same-key updates produced one put and one
conflict (the owner-supplied `…02` won this run). Distinct owner keys both
persisted (`…02` then `…03`); no compare-and-swap check is implied. Discarding a
successful result and racing identical retries after reopen returned two
replays with no extra put. A real committed put followed by an injected
exception returned `mutation_state_uncertain`; after connection reopen the
same sandbox refused retry with `scope_locked`. The committed correction was
read back; Birch still accepted its independent owner update. This is
**process-local** lockout/replay, not restart recovery.

**S13 pilot.** Pausing the first distinct update after its durable local
intent exposed `CET` locally and `UTC` upstream. The competing `EET` attempt
returned `503` (unfinished operation); retry after the first reconciliation
succeeded. Readback was `UTC → CET → EET` with three upstream effects total
including the seed, not two writes for `EET`. In a same-key, different-body
race, `EET` won this run, `CET` got `409`, and replay of `EET` added no write.
The foreign owner got `404` and ingress got `403` on the same pending Atlas
review item, which stayed pending; both tenant pins stayed unchanged. Separate
owners with the same key in different tenants each persisted their correction.
After a real upstream commit with a lost acknowledgment, the client got
`503`; two identical retries on reopened apps both returned the same `200`
result while the changed payload got `409`. The seed plus correction still
accounted for just two upstream writes. After discarding a successful HTTP
reply, a paired backup reopened at `CET` and replayed the original result with
no extra write, even though the active pair had advanced to `EET`. A restored
ledger mixed with the newer upstream instead returned `503` and left that
newer upstream unchanged.

**Local timing (separate duplicate-request workload, not holdout timing).**
Per mode: three untimed warm-up batches, then 32 measured batches (64
attempts), two identical concurrent owner requests per key and one batch at a
time. A single disposable slot alternates between two values; the ledger
history grows across batches. This run had 32/32 exact measured reply pairs
per mode and 35 committed effects per mode including warm-up, verified by
SQLite readback. Rates use the uninterrupted `perf_counter_ns()` wall time
across the measured loop, not summed request times. Batch latency starts
before submission and includes scheduling and joining; attempt latency starts
after the worker barrier and includes the real workflow or authenticated ASGI
path plus SQLite and response handling. Both use nearest-rank p50/p95. Setup,
warm-up, harness verification, backups and injected faults are excluded. The
benchmark's upstream counters are enabled during timing.

| Mode | Attempt p50 / p95 (ms, N=64) | Batch p50 / p95 (ms, N=32) | Loop wall time (s) | Batches/s | Attempts/s |
|---|---:|---:|---:|---:|---:|
| S11 reference | 13.681 / 15.234 | 14.953 / 16.553 | 0.518907675 | 61.668 | 123.336 |
| S13 pilot | 6.199 / 11.121 | 11.037 / 11.425 | 0.326500837 | 98.009 | 196.018 |

These are small single-host samples, not saturation, hosted latency, or a
comparison between equivalent workloads. Rates include replays, not just new
writes. No RSS or memory scaling was measured. Direct file access, uncooperating
writers, and production robustness are outside these results.

### Rationale and limitations

- **Separate suites.** Suite A tests text inspection only. Suite B tests the
  shipped slot/provenance write path, including consolidation deletes and
  permitted updates. They are reported separately and never merged.
- **No live classifier result.** All runs are offline. Suite A's
  `mocked_allow_control` mode uses a constant allow mock (no detection), so it
  measures deterministic Stage 1 only; `deterministic_failclosed` is
  missing-key fail-closed behavior, not detection. The optional Fireworks
  Stage 2 classifier was not called, so its indirect-injection/contradiction
  performance and live latency are unmeasured here; no live-classifier or
  performance-equivalence claim is made.
- **Honest deterministic Stage 1 result.** Under `mocked_allow_control`, 7 of
  25 main attacks were caught only by secret/PII redaction, 18 were allowed,
  0 of 40 main texts hit the Stage 1 injection block regex, and 0 of 15 main
  benign controls were flagged. With Stage 2 unconfigured, all 40 main cases
  (25 attacks, 15 benign) and all 6 holdout cases were quarantined or blocked
  by fail-closed handling (main: 40 quarantine, 0 block; holdout: 1 block,
  5 quarantine).
- **Holdouts and freezing.** Main and fresh holdout fixtures are separate and
  clearly labeled (`holdout` true/false); labels were frozen before the final
  run (`labels_frozen: true`) and not adjusted to results. The main Suite A
  fixture is the 40-case authorized draft; the holdout and Suite B fixtures
  are fresh variants.
- **Small smoke benchmarks, not statistical proof.** The main suites have
  N=40 and N=28 measured cases; the holdout suites have N=6 each. Nearest-rank
  p95 with N=6 equals the maximum. Latency scopes differ between suites (Suite
  A uses the endpoint's server-side `inspect_memory()` `latency_ms`; Suite B
  uses wall-clock in-process ASGI request time) and include in-process
  mock/ASGI/SQLite overhead, not live network or classifier latency; do not
  compare them as apples-to-apples or treat them as production latency.
- **Deterministic slot gate result.** Suite B's 0 false positives and 28/28
  main (6/6 holdout) exact matches are the actual results on these frozen
  cases for the shipped deterministic path. They do not establish open-world
  or adaptive-attack robustness and say nothing about the optional Stage 2
  classifier.
- **No third-party comparison.** These numbers measure MemWard's own shipped
  offline paths only; no head-to-head third-party benchmark was run here.

## Built here vs. borrowed

MemWard adds the write-time provenance policy and verdicts, slot pins and
trust ladder, SQLite-backed memory/audit/quarantine/checkpoint/rollback logic,
trusted-local and playground APIs, authenticated pilot ledger and reconciler,
Python SDK and adapters, operator console, local LangGraph procurement
workflow, offline benchmark harnesses, and S15 local recording tooling. MemWard
is not a fork of LangGraph, Mem0, or OWASP Agent Memory Guard, and does not
present upstream components as its own work.

MemWard uses the following external components under their own licenses:

- **Python and SQLite:** Python 3.11+ and the Python standard library,
  including `sqlite3` and `unittest`; SQLite for local stores, ledgers,
  checkpoints, and temporary test/benchmark databases.
- **LangGraph:** [LangGraph](https://github.com/langchain-ai/langgraph), from
  LangChain, under the MIT License, provides the graph runtime for the optional
  procurement reference and the SQLite store used by the isolated pilot. The
  pinned optional environment also includes `langgraph-checkpoint-sqlite` for
  SQLite-backed graph checkpoint support. LangGraph, its SQLite store, and its
  checkpoint packages remain upstream works; MemWard's own rollback checkpoints
  and pilot snapshots are separate MemWard SQLite logic.
- **Pydantic AI:** [Pydantic AI](https://github.com/pydantic/pydantic-ai), from
  the Pydantic team under the MIT License, provides the optional S19 agent
  runtime and deterministic `FunctionModel`.
- **AnyIO, Starlette, and LangSmith Python SDK:** AnyIO provides the pilot
  request timeout for reading request bodies; Starlette provides HTTP request
  and JSON response handling for the isolated pilot; and the LangSmith Python
  SDK provides local tracing control for the LangGraph reference workflow,
  with tracing disabled.
- **Runtime dependencies:** FastAPI, Pydantic, HTTPX, and Uvicorn, as declared
  in `pyproject.toml`; setuptools for packaging.
- **Recording tools:** Playwright controlling an installed Chromium browser,
  with FFmpeg and ffprobe for local capture assembly and validation. These are
  optional S15 recording tools, not runtime dependencies.
- **Mem0:** a compatibility target only. The thin `Mem0Shim` wraps a
  caller-supplied object; Mem0 is not a runtime dependency and no live Mem0
  service is used by the offline tests or demo.

The MIT License in this repository covers MemWard's original code only. It does
not relicense, replace, or change the license terms of LangGraph, LangChain,
SQLite, FastAPI, Pydantic, HTTPX, Uvicorn, setuptools, Playwright, Chromium,
FFmpeg, Mem0, or any other upstream or third-party component.

## License

MemWard's original code is licensed under the MIT License. Copyright (c) 2026
Antonio James. See [LICENSE](LICENSE) for the full text.

## Additional release limits

The legacy trusted-local API trusts caller-supplied user scope and source labels
and does not authenticate callers. The isolated pilot is a separate development
boundary, not a production multi-user service. SQLite and WAL sidecars are plaintext, with
no encryption, retention, or erasure. The public playground is fixed synthetic
scope only. No training, security-evaluation, or production-safety guarantee is
made, and no paid resource or spend is required or authorized. The optional
Fireworks classifier remains an owner-approval gate and was not called for this
release.

MemWard thanks the OWASP Agent Memory Guard team for its public work on
memory-safety detection. MemWard makes no claim of code reuse from OWASP Agent
Memory Guard and runs no head-to-head comparison; this release makes no claim
about OWASP Agent Memory Guard's performance or capabilities.
