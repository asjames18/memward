# Standalone SQLite store

[← Back to README](../README.md)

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
