# Operator console and playgrounds

[← Back to README](../README.md)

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

### Hosted playground Worker (live fixed replay)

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

**Live:** this fixed replay is deployed at [memward.melanatedintech.com](https://memward.melanatedintech.com) — home page plus the four fictional presets, no signup, no free-form input.

**Owner gate for future deploys.** After explicit owner approval and review of the source, generated results, and local tests, the owner may run `wrangler deploy --config landing/wrangler.jsonc` from the repo root using their already authenticated Wrangler and existing Cloudflare account. Keep the existing custom-domain config; do not attach assets, secrets, bindings, a proxy, or a backend. After an approved deploy, the owner should manually confirm on `memward.melanatedintech.com` that the home and all four presets return `200`, the comparisons match the reviewed replay, and that `/unknown`, `/health`, `/v1/events`, `/v1/playground/run`, and a POST to `/playground` return `404`. If verification fails, stop and have the owner restore the previous Worker version.
