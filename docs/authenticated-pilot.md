# Isolated authenticated pilot

[← Back to README](../README.md)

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
