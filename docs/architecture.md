# Architecture: write path, slot gate, and rollback

[← Back to README](../README.md)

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
