# MemWard

**MemWard pins each AI-agent fact to the trust level of the source that
established it, and quarantines writes that can't match that trust.**

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Tests: 211](https://img.shields.io/badge/tests-211%20passing-brightgreen.svg)

**Live demo:** [memward.melanatedintech.com](https://memward.melanatedintech.com)
— fixed fictional replay, no signup. Built by
[Melanated in Tech](https://melanatedintech.com).

## The 30-second version

An owner sets a payout IBAN. Later, an agent — reading an untrusted email,
webpage, or tool result — tries to replace it with a one-digit-changed
account. A normal memory store saves the new value. MemWard quarantines the
write: the fact was pinned by an owner-level source, and the update can't
prove matching provenance. The original stays until a trusted source
approves the change.

Verdicts on every write: `allow`, `redact`, `quarantine`, or `block`.

## The trust model, plainly

MemWard does **not** verify that a writer is the owner. Your app
authenticates users and labels each write with its source trust
(`owner_direct` > `owner_delegated` > `verified_integration` >
`agent_inferred` > `unknown`). MemWard enforces the ladder: a lower-trust
write cannot overwrite or delete a fact pinned by a higher-trust source —
it is quarantined for review instead.

Open code, protected memory: the gate is inspectable open source; the facts it guards stay behind your app's authentication.

Disclosed limit: if an attacker fully takes over the owner's authenticated
account, their writes arrive owner-level. What MemWard stops is the far
more common path — untrusted content (email, web, tool output) quietly
rewriting what your agent remembers.

## What's here

- Deterministic slot-provenance gate (9 fact-slot types) — the hot path,
  no model call required
- Optional semantic classifier as an async reviewer (Layer 4, off by default)
- Quarantine queue, audit log, snapshot rollback (MemWard state only)
- Python SDK + adapters; LangGraph and Pydantic AI reference examples
- 211 combined Python tests; offline benchmark suites with held-out cases
  (Suite B slot provenance: 28/28 expected, 0 false positives)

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

Build history (Fireworks Buildathon, Dec 2026) is kept in [docs/build-log.md](docs/build-log.md).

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

## Examples

- **LangGraph** procurement reference (synchronous): [`examples/langgraph/`](examples/langgraph/)
- **Pydantic AI** timezone reference (asynchronous): [`examples/pydantic_ai/`](examples/pydantic_ai/)
- **Python SDK** and adapters: [`sdk/memward/`](sdk/memward/)

Full walkthroughs: [docs/sdk-and-examples.md](docs/sdk-and-examples.md).

## Benchmarks (offline, measured)

All data is fictional; no run used a live classifier or external network.
Suites are reported separately, raw counts, with held-out cases.

- **Suite B — slot provenance write path:** 28/28 exact match on main cases
  (18 attacks, 10 benign), 0 false positives, p50/p95 2.145/3.621 ms.
- **Suite A — text inspection:** deterministic Stage 1 only; provenance,
  not prompt-injection blocking, is the product. Full tables, holdouts,
  methodology, and limitations: [docs/benchmarks.md](docs/benchmarks.md).

## Documentation

- [Architecture: write path, slot gate, and rollback](docs/architecture.md)
- [Operator console and playgrounds](docs/operator-console.md)
- [Python SDK and framework examples](docs/sdk-and-examples.md)
- [Isolated authenticated pilot](docs/authenticated-pilot.md)
- [Standalone SQLite store](docs/storage.md)
- [Benchmarks (offline)](docs/benchmarks.md)
- [Built here vs. borrowed](docs/built-vs-borrowed.md)
- [Build log (Fireworks Buildathon, Dec 2026)](docs/build-log.md)

## License

MemWard's original code is licensed under the MIT License. Copyright (c) 2026
Antonio James. See [LICENSE](LICENSE) for the full text. Upstream components
(LangGraph, Pydantic AI, FastAPI, SQLite, and others) remain under their own
licenses — see [docs/built-vs-borrowed.md](docs/built-vs-borrowed.md).

## Release limits

The legacy trusted-local API trusts caller-supplied user scope and source
labels and does not authenticate callers. The isolated pilot is a separate
development boundary, not a production multi-user service. SQLite and WAL
sidecars are plaintext, with no encryption, retention, or erasure. The public
playground is fixed synthetic scope only. No training, security-evaluation, or
production-safety guarantee is made. The optional Fireworks classifier remains
an owner-approval gate and was not called for this release.

MemWard thanks the OWASP Agent Memory Guard team for its public work on
memory-safety detection. MemWard makes no claim of code reuse from OWASP Agent
Memory Guard and runs no head-to-head comparison.
