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
- **Limits:** No storage, caller authentication, rate limiting, or request-body
  byte limit. Bind locally rather than exposing this service. Pattern-based
  redaction is incomplete: unmatched candidate and context text may reach the
  provider. Classifier verdicts can be wrong; neither stage guarantees detection.
