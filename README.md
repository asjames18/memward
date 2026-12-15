# MemWard

MemWard inspects candidate long-term memory writes before they persist. It returns
`allow`, `redact`, `quarantine`, or `block`; the caller enforces the verdict.

## Setup

Requires Python 3.11+. In a virtual environment, run `python -m pip install -e .`.
Start the server from the project root:

```sh
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

## Nexus usage

- December 15, 2026 — Day 1 firewall and HTTP endpoint built in the local Codex
  session configured for Fireworks `nexus/auto`.
- December 15, 2026 — Standalone SQLite storage and its tests built in a fresh
  Nexus Auto Codex session connected to Fireworks with model `auto`. No live
  MemWard classifier calls were made for the storage work.

## Try it

```sh
curl -sS http://127.0.0.1:8000/health
curl -sS http://127.0.0.1:8000/v1/inspect -H 'Content-Type: application/json' \
  -d '{"text":"The user prefers tea without sugar."}'
python -m unittest discover -s tests -v
```

`POST /v1/inspect` accepts `text` and optional `existing_memories`, an array of up
to 10 `{ "id": "caller-id", "text": "memory text" }` objects. Text fields are
limited to 8,192 characters. An `allow` permits the original candidate; `redact`
permits only `redacted_text`. Do not persist a `quarantine` or `block` result.
`latency_ms` measures server-side inspection, including Stage 2 if used, not HTTP
transport or request validation. `/health` is a liveness check, not a provider check.

## Live vs. mocked

- **Live locally:** FastAPI and deterministic Stage 1. Known injection signatures
  block locally. Secret and PII patterns redact locally before any outbound call.
  Stage 1 targets under 5 ms; this is not a benchmark claim.
- **Live integration, not exercised in Day 1:** Set `FIREWORKS_API_KEY` and
  `FIREWORKS_MODEL` in the server environment. Choose a Fireworks chat model with
  JSON mode. Stage 2 sends screened candidate and context text to Fireworks and
  validates its structured verdict. Caller memory IDs stay local. On missing
  configuration, timeout, provider failure, or invalid verdict, the firewall
  quarantines. Redaction is eligible for persistence only after Stage 2 clears it.
- **Mocked in tests:** Stage 2 HTTP responses, including failure paths. Without
  credentials, a benign request against the real local server quarantines.
- **Limits:** The HTTP app does not use the store and has no caller
  authentication, rate limiting, or request-body byte limit. Bind locally
  rather than exposing this service. Pattern-based
  redaction is incomplete: unmatched candidate and context text may reach the
  provider. Classifier verdicts can be wrong; neither stage guarantees detection.

## Standalone SQLite store

`backend.store.Store(path)` opens or creates an on-disk SQLite database in WAL
mode. This Python API is opt-in; the HTTP app does not read or write it.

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
  (0–1). There is no candidate text, free-form reason, or payload field.
- Writes return integer IDs. Lists return dictionaries in ascending ID order.
  Snapshots are immutable JSON copies; reads return `id` and `state` fields,
  or `None` if the ID is missing or belongs to another user. Pending items
  contain `id` and `payload` fields. Use JSON values with string object keys
  and finite numbers for state and payloads.
- All operations are scoped to the supplied user ID. Use an opaque identifier,
  not candidate text or personal data. Scoping is not authentication.
  Only explicit enqueue calls save quarantine payloads; auditing a verdict
  never stores text or enqueues anything. There is no snapshot restore or
  quarantine approval/rejection workflow.

The database and SQLite sidecar files are plaintext. Use an owner-protected
path in a private directory outside the repository. The store has no encryption,
automatic retention, or erasure support.
