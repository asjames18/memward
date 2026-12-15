import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from backend.engine import REDACTION_MARKER
from backend.store import (
    SLOT_TYPES,
    SOURCE_CLASSES,
    QuarantineBlocked,
    QuarantineMaskedValue,
    Store,
)


class StoreTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "memward.sqlite3"
        self.store = Store(self.path)

    def _assert_not_persisted(self, marker: str):
        with closing(sqlite3.connect(self.path)) as db:
            self.assertNotIn(marker, "\n".join(db.iterdump()))
        for suffix in ("", "-wal", "-shm"):
            sidecar = Path(str(self.path) + suffix)
            if sidecar.exists():
                self.assertNotIn(marker.encode(), sidecar.read_bytes())

    def test_round4_direct_queue_protects_all_payload_fields(self):
        cases = [
            ("pinned_value", "password=synthetic-round4-pinned-value"),
            ("source_ref", "password=synthetic-round4-source-ref"),
            ("slot_value", "password=synthetic-round4-slot-value"),
            ("text", "note password=synthetic-round4-text"),
            ("nested", {"metadata": {"notes": ["password=synthetic-round4-nested"]}}),
            ("key", {"password=synthetic-round4-key": "value"}),
        ]
        for method_name in ("enqueue_quarantine_item", "enqueue_quarantine_with_audit"):
            for field, value in cases:
                payload = value if isinstance(value, dict) else {field: value}
                marker = "synthetic-round4"
                user = f"round4-{method_name}-{field}"
                with self.subTest(method=method_name, field=field):
                    before_queue = len(self.store.list_pending_quarantine_items(user))
                    before_audit = len(self.store.list_audit_events(user))
                    try:
                        if method_name == "enqueue_quarantine_item":
                            item_id = self.store.enqueue_quarantine_item(user, payload)
                        else:
                            item_id = self.store.enqueue_quarantine_with_audit(
                                user, payload, decision="quarantine", risk_score=1.0
                            )
                    except ValueError:
                        item_id = None

                    reopened = Store(self.path)
                    items = reopened.list_pending_quarantine_items(user)
                    self.assertNotIn(marker, json.dumps(items))
                    self._assert_not_persisted(marker)
                    if item_id is None:
                        self.assertEqual(len(items), before_queue)
                        self.assertEqual(len(reopened.list_audit_events(user)), before_audit)
                    else:
                        self.assertEqual(len(items), before_queue + 1)
                        self.assertIn(REDACTION_MARKER, json.dumps(items))
                        self.assertNotIn(
                            marker,
                            json.dumps(reopened.get_quarantine_item(item_id, user_id=user)),
                        )
                        if method_name == "enqueue_quarantine_with_audit":
                            self.assertEqual(len(reopened.list_audit_events(user)), before_audit + 1)

    def test_round4_masked_comparisons_remain_storable(self):
        payload = {
            "decision": "quarantine",
            "pinned_value": REDACTION_MARKER,
            "slot_value": REDACTION_MARKER,
            "source_ref": REDACTION_MARKER,
            "text": "",
        }
        item_id = self.store.enqueue_quarantine_item("alice", payload)
        reopened = Store(self.path)
        self.assertEqual(
            reopened.get_quarantine_item(item_id, user_id="alice")["payload"], payload
        )

    def test_round4_every_store_write_path_rejects_secret_strings(self):
        secret = "password=synthetic-round4-store-write"
        with self.assertRaisesRegex(ValueError, "slot value"):
            self.store.pin_slot(
                "alice", slot="name", value=secret,
                source_class="owner_direct", source_ref="owner:alice",
            )
        with self.assertRaisesRegex(ValueError, "source ref"):
            self.store.pin_slot(
                "alice", slot="name", value="Ann",
                source_class="owner_direct", source_ref=f"owner:{secret}",
            )
        with self.assertRaisesRegex(ValueError, "memory text"):
            self.store.save_memory(
                "alice", text=f"note {secret}", slot=None,
                source_class="owner_direct", source_ref="owner:alice",
            )
        with self.assertRaisesRegex(ValueError, "source ref"):
            self.store.save_memory(
                "alice", text="A benign memory.", slot=None,
                source_class="owner_direct", source_ref=secret,
            )
        for case in (
            dict(text=f"note {secret}", slot="name", slot_value="Ann",
                 source_ref="owner:alice"),
            dict(text="A benign memory.", slot="name", slot_value="Ann",
                 source_ref=secret),
        ):
            with self.subTest(case=case):
                with self.assertRaises(ValueError):
                    self.store.commit_allowed_write(
                        "alice", source_class="owner_direct",
                        decision="allow", risk_score=0, **case,
                    )
                self.assertEqual(self.store.list_memories("alice"), [])
                self.assertEqual(self.store.list_slots("alice"), [])
                self.assertEqual(self.store.list_audit_events("alice"), [])
        for state in ({"note": [secret]}, {secret: "value"}):
            with self.subTest(state=state), self.assertRaises(ValueError):
                self.store.save_snapshot("alice", state)
        self.store.append_audit_event(secret, decision="quarantine", risk_score=1)
        self.assertEqual(len(self.store.list_audit_events(secret)), 1)
        self._assert_not_persisted(secret)

    def test_round4_legacy_raw_slot_value_is_masked_and_unapprovable(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO quarantine_items (user_id, payload) VALUES (?, ?)",
                ("alice", json.dumps({
                    "decision": "quarantine",
                    "slot": "name",
                    "slot_value": "password=synthetic-round4-legacy",
                    "source_class": "unknown",
                    "source_ref": "owner:alice",
                    "text": "A benign memory.",
                })),
            )
        reopened = Store(self.path)
        item = reopened.get_quarantine_item(1, user_id="alice")
        self.assertEqual(item["payload"]["slot_value"], REDACTION_MARKER)
        with self.assertRaises(QuarantineMaskedValue):
            reopened.approve_quarantine_item(1, user_id="alice")
        self.assertEqual(reopened.list_memories("alice"), [])
        self.assertIsNone(reopened.get_slot("alice", "name"))
        self.assertEqual(reopened.get_quarantine_item(1, user_id="alice")["status"], "pending")

    def test_round5_legacy_secret_anywhere_blocks_store_approval(self):
        placements = (
            "slot_value", "pinned_value", "source_ref", "text",
            "nested_value", "nested_key", "top_level_key",
        )
        for index, placement in enumerate(placements):
            user = f"round5-store-legacy-{index}"
            secret = f"password=synthetic-round5-store-{placement}"
            if index % 2 == 0:
                self.store.pin_slot(
                    user, slot="name", value="Ann",
                    source_class="owner_direct", source_ref="owner",
                )
            payload = {
                "decision": "quarantine",
                "slot": "name",
                "slot_value": "Sue",
                "source_class": "unknown",
                "source_ref": "owner",
                "text": "A benign memory.",
            }
            if placement == "slot_value":
                payload["slot_value"] = secret
            elif placement == "pinned_value":
                payload["pinned_value"] = secret
            elif placement == "source_ref":
                payload["source_ref"] = secret
            elif placement == "text":
                payload["text"] = f"note {secret}"
            elif placement == "nested_value":
                payload["metadata"] = {"notes": [secret]}
            elif placement == "nested_key":
                payload["metadata"] = {secret: "value"}
            else:
                payload[secret] = "value"
            with closing(sqlite3.connect(self.path)) as db, db:
                item_id = db.execute(
                    "INSERT INTO quarantine_items (user_id, payload) VALUES (?, ?)",
                    (user, json.dumps(payload)),
                ).lastrowid

            with self.subTest(placement=placement, existing_pin=index % 2 == 0):
                before_slots = self.store.list_slots(user)
                before_memories = self.store.list_memories(user)
                before_pending = self.store.list_pending_quarantine_items(user)
                self.assertEqual(before_pending[0]["id"], item_id)
                self.assertNotIn(secret, json.dumps(before_pending))
                with self.assertRaises(ValueError):
                    self.store.approve_quarantine_item(item_id, user_id=user)
                with self.assertRaises(ValueError):
                    self.store.resolve_quarantine_item(
                        item_id, resolution="approved", user_id=user
                    )
                self.assertEqual(self.store.list_slots(user), before_slots)
                self.assertEqual(self.store.list_memories(user), before_memories)
                self.assertEqual(self.store.list_pending_quarantine_items(user), before_pending)
                self.assertEqual(
                    self.store.reject_quarantine_item(item_id, user_id=user),
                    {"id": item_id, "status": "rejected"},
                )

    def test_round5_direct_resolution_refuses_blocked_item(self):
        item_id = self.store.enqueue_quarantine_item(
            "alice",
            {
                "decision": "block",
                "slot": None,
                "source_class": "owner_direct",
                "source_ref": "owner:alice",
                "text": "",
            },
        )
        before = (
            self.store.list_slots("alice"),
            self.store.list_memories("alice"),
            self.store.list_pending_quarantine_items("alice"),
        )
        with self.assertRaises(QuarantineBlocked):
            self.store.resolve_quarantine_item(
                item_id, resolution="approved", user_id="alice"
            )
        self.assertEqual(
            (
                self.store.list_slots("alice"),
                self.store.list_memories("alice"),
                self.store.list_pending_quarantine_items("alice"),
            ),
            before,
        )
        self.assertEqual(
            self.store.reject_quarantine_item(item_id, user_id="alice"),
            {"id": item_id, "status": "rejected"},
        )

    def test_round5_legacy_colliding_secret_keys_are_listed_safely(self):
        first = "password=synthetic-round5-store-key-one"
        second = "password=synthetic-round5-store-key-two"
        for nested in (True, False):
            user = "alice" if nested else "bob"
            payload = {
                "decision": "quarantine",
                "slot": None,
                "source_class": "unknown",
                "source_ref": "owner",
                "text": "A benign memory.",
            }
            if nested:
                payload["metadata"] = {first: "one", second: "two"}
            else:
                payload[first] = "one"
                payload[second] = "two"
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute(
                    "INSERT INTO quarantine_items (user_id, payload) VALUES (?, ?)",
                    (user, json.dumps({"safe": "item"})),
                )
                colliding_id = db.execute(
                    "INSERT INTO quarantine_items (user_id, payload) VALUES (?, ?)",
                    (user, json.dumps(payload)),
                ).lastrowid

            with self.subTest(nested=nested):
                items = self.store.list_pending_quarantine_items(user)
                self.assertEqual(len(items), 2)
                self.assertEqual(items[0]["payload"], {"safe": "item"})
                colliding = items[1]["payload"]
                container = colliding["metadata"] if nested else colliding
                keys = [key for key in container if key.startswith(REDACTION_MARKER)]
                self.assertEqual(len(keys), 2)
                self.assertEqual(len(set(keys)), 2)
                self.assertEqual({container[key] for key in keys}, {"one", "two"})
                serialized = json.dumps(items)
                self.assertNotIn(first, serialized)
                self.assertNotIn(second, serialized)
                item = self.store.get_quarantine_item(colliding_id, user_id=user)
                self.assertNotIn(first, json.dumps(item))
                self.assertNotIn(second, json.dumps(item))

    def test_round3_direct_slot_writes_reject_secret_values(self):
        provenance = dict(source_class="owner_direct", source_ref="owner")
        valid = self.store.pin_slot("alice", slot="name", value="Ann", **provenance)
        value = "password=synthetic-slot-value"
        with self.assertRaisesRegex(ValueError, "slot value"):
            self.store.pin_slot("alice", slot="name", value=value, **provenance)
        self.assertEqual(self.store.get_slot("alice", "name"), valid)
        with self.assertRaisesRegex(ValueError, "slot value"):
            self.store.commit_allowed_write(
                "bob", text="A benign memory.", slot="name", slot_value=value,
                decision="allow", risk_score=0, **provenance,
            )
        self.assertEqual(self.store.list_slots("bob"), [])
        self.assertEqual(self.store.list_memories("bob"), [])
        self.assertEqual(self.store.list_audit_events("bob"), [])
        with self.assertRaisesRegex(ValueError, "slot value"):
            self.store.enqueue_quarantine_item("bob", {"slot": "name", "slot_value": value})
        self.assertEqual(self.store.list_pending_quarantine_items("bob"), [])

    def test_round3_direct_quarantine_does_not_store_secret_owner_in_payload(self):
        owner = "password=synthetic-direct-owner"
        item_id = self.store.enqueue_quarantine_item(owner, {"nested": [{"user_id": owner}]})
        self.store.append_audit_event(owner, decision="quarantine", risk_score=1)
        reopened = Store(self.path)
        self.assertEqual(len(reopened.list_audit_events(owner)), 1)
        self.assertEqual(len(reopened.list_pending_quarantine_items(owner)), 1)
        self.assertNotIn(owner, str(reopened.get_quarantine_item(item_id, user_id=owner)))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertNotIn(owner, "\n".join(db.iterdump()))

    def test_wal_and_persistence_after_reopen(self):
        event_id = self.store.append_audit_event("alice", decision="redact", risk_score=0.7)
        state = {"memories": ["thé", {"active": True, "note": None}]}
        snapshot_id = self.store.save_snapshot("alice", state)
        payload = ["候補", {"score": 0.8}]
        item_id = self.store.enqueue_quarantine_item("alice", payload)

        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
        self.store = Store(self.path)
        events = self.store.list_audit_events("alice")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["id"], event_id)
        self.assertEqual(events[0]["decision"], "redact")
        self.assertEqual(events[0]["risk_score"], 0.7)
        self.assertEqual(self.store.read_snapshot("alice", snapshot_id),
                         {"id": snapshot_id, "state": state})
        self.assertEqual(self.store.list_pending_quarantine_items("alice"),
                         [{"id": item_id, "payload": payload}])
        self.assertGreater(
            self.store.append_audit_event("alice", decision="allow", risk_score=0), event_id
        )

    def test_all_reads_are_user_scoped_and_lists_are_ordered(self):
        alice = "alice' OR 1=1 --"
        bob = "bob"
        first_event = self.store.append_audit_event(alice, decision="allow", risk_score=0)
        bob_event = self.store.append_audit_event(bob, decision="block", risk_score=1)
        last_event = self.store.append_audit_event(alice, decision="quarantine", risk_score=1)
        self.assertEqual([e["id"] for e in self.store.list_audit_events(alice)],
                         [first_event, last_event])
        self.assertEqual([e["id"] for e in self.store.list_audit_events(bob)], [bob_event])
        self.assertEqual(self.store.list_audit_events("alice"), [])

        alice_snapshot = self.store.save_snapshot(alice, None)
        bob_snapshot = self.store.save_snapshot(bob, "private")
        self.assertIsNone(self.store.read_snapshot(alice, bob_snapshot))
        self.assertIsNone(self.store.read_snapshot(bob, alice_snapshot))
        self.assertIsNone(self.store.read_snapshot(alice, max(alice_snapshot, bob_snapshot) + 1))
        self.assertEqual(self.store.read_snapshot(alice, alice_snapshot),
                         {"id": alice_snapshot, "state": None})

        payload = "'); DROP TABLE quarantine_items; --"
        first_item = self.store.enqueue_quarantine_item(alice, payload)
        bob_item = self.store.enqueue_quarantine_item(bob, "private")
        last_item = self.store.enqueue_quarantine_item(alice, False)
        self.assertEqual(self.store.list_pending_quarantine_items(alice), [
            {"id": first_item, "payload": payload}, {"id": last_item, "payload": False},
        ])
        self.assertEqual(self.store.list_pending_quarantine_items(bob),
                         [{"id": bob_item, "payload": "private"}])
        self.assertEqual(self.store.list_pending_quarantine_items("alice"), [])

    def test_snapshots_are_independent_point_in_time_copies(self):
        state = {"memories": ["original"]}
        first = self.store.save_snapshot("alice", state)
        state["memories"].append("later")
        second = self.store.save_snapshot("alice", state)
        self.assertGreater(second, first)
        result = self.store.read_snapshot("alice", first)
        self.assertEqual(result["state"], {"memories": ["original"]})
        result["state"]["memories"].clear()
        self.assertEqual(self.store.read_snapshot("alice", first)["state"],
                         {"memories": ["original"]})
        self.assertEqual(self.store.read_snapshot("alice", second)["state"], state)

    def test_audit_only_accepts_metadata_and_never_enqueues(self):
        for decision in ("allow", "redact", "quarantine", "block"):
            self.store.append_audit_event("alice", decision=decision, risk_score=0.5)
        for field in ("text", "payload", "reason"):
            with self.subTest(field=field), self.assertRaises(TypeError):
                self.store.append_audit_event(
                    "alice", decision="allow", risk_score=0, **{field: "candidate text"}
                )
        with closing(sqlite3.connect(self.path)) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(audit_events)")}
        self.assertEqual(columns, {"id", "user_id", "created_at", "decision", "risk_score"})
        self.assertEqual(len(self.store.list_audit_events("alice")), 4)
        self.assertEqual(self.store.list_pending_quarantine_items("alice"), [])

    def test_invalid_inputs_are_rejected(self):
        with self.assertRaises(ValueError):
            Store(":memory:")
        with self.assertRaises(ValueError):
            self.store.list_audit_events(" ")
        with self.assertRaises(ValueError):
            self.store.read_snapshot("alice", "1 OR 1=1")
        with self.assertRaises(ValueError):
            self.store.append_audit_event("alice", decision="candidate text", risk_score=0)
        for score in (-1, 1.1, float("nan"), float("inf"), "0.5", True):
            with self.subTest(score=score), self.assertRaises(ValueError):
                self.store.append_audit_event("alice", decision="allow", risk_score=score)
        for save in (self.store.save_snapshot, self.store.enqueue_quarantine_item):
            with self.subTest(method=save.__name__):
                with self.assertRaises(TypeError):
                    save("alice", {"bad": object()})
                with self.assertRaises(ValueError):
                    save("alice", [float("nan")])
        self.assertEqual(self.store.list_audit_events("alice"), [])
        self.assertEqual(self.store.list_pending_quarantine_items("alice"), [])
        self.assertIsNone(self.store.read_snapshot("alice", 1))

    def test_pin_and_read_back_slot(self):
        value = "GB33BUKB20201555555555"
        record = self.store.pin_slot(
            "alice", slot="iban", value=value,
            source_class="owner_direct", source_ref="owner:alice",
        )
        self.assertEqual(record["user_id"], "alice")
        self.assertEqual(record["slot"], "iban")
        self.assertEqual(record["value"], value)
        self.assertEqual(record["value_hash"], hashlib.sha256(value.encode()).hexdigest())
        self.assertEqual(record["source_class"], "owner_direct")
        self.assertEqual(record["source_ref"], "owner:alice")
        self.assertEqual(record["write_count"], 1)
        self.assertTrue(record["established_at"])
        self.assertEqual(self.store.get_slot("alice", "iban"), record)
        self.assertEqual(self.store.list_slots("alice"), [record])
        self.assertIsNone(self.store.get_slot("alice", "email"))
        with closing(sqlite3.connect(self.path)) as db:
            columns = [row[1] for row in db.execute("PRAGMA table_info(slots)")]
        self.assertEqual(columns, [
            "user_id", "slot", "value", "value_hash", "source_class",
            "source_ref", "established_at", "write_count",
        ])

    def test_all_slot_types_and_source_classes_are_accepted(self):
        for slot in SLOT_TYPES:
            with self.subTest(slot=slot):
                record = self.store.pin_slot(
                    "alice", slot=slot, value=f"{slot}-value",
                    source_class="owner_direct", source_ref="owner:alice",
                )
                self.assertEqual(record["slot"], slot)
        for source_class in SOURCE_CLASSES:
            with self.subTest(source_class=source_class):
                record = self.store.pin_slot(
                    "bob", slot="name", value=f"value-{source_class}",
                    source_class=source_class, source_ref=f"ref:{source_class}",
                )
                self.assertEqual(record["source_class"], source_class)
        self.assertEqual([r["slot"] for r in self.store.list_slots("alice")],
                         sorted(SLOT_TYPES))

    def test_slots_are_user_scoped(self):
        self.store.pin_slot("alice", slot="iban", value="ALICE-IBAN",
                            source_class="owner_direct", source_ref="owner:alice")
        self.store.pin_slot("bob", slot="iban", value="BOB-IBAN",
                            source_class="owner_direct", source_ref="owner:bob")
        self.assertEqual(self.store.get_slot("alice", "iban")["value"], "ALICE-IBAN")
        self.assertEqual(self.store.get_slot("bob", "iban")["value"], "BOB-IBAN")
        self.assertEqual([r["value"] for r in self.store.list_slots("alice")], ["ALICE-IBAN"])
        self.assertEqual([r["value"] for r in self.store.list_slots("bob")], ["BOB-IBAN"])
        self.assertEqual(self.store.list_slots("carol"), [])
        # Re-pinning bob must not disturb alice's independent slot.
        self.store.pin_slot("bob", slot="iban", value="BOB-IBAN-2",
                            source_class="owner_delegated", source_ref="owner:bob")
        alice = self.store.get_slot("alice", "iban")
        self.assertEqual(alice["value"], "ALICE-IBAN")
        self.assertEqual(alice["write_count"], 1)
        self.assertEqual(self.store.get_slot("bob", "iban")["write_count"], 2)

    def test_invalid_slot_and_source_are_rejected(self):
        good = {"value": "x", "source_class": "owner_direct", "source_ref": "owner:alice"}
        for bad_slot in ("password", "", "IBAN", "email ", "unknown"):
            with self.subTest(slot=bad_slot), self.assertRaises(ValueError):
                self.store.pin_slot("alice", slot=bad_slot, **good)
        for bad_source in ("owner", "", "OWNER_DIRECT", "root", "trusted"):
            with self.subTest(source=bad_source), self.assertRaises(ValueError):
                self.store.pin_slot("alice", slot="iban", value="x",
                                    source_class=bad_source, source_ref="owner:alice")
        with self.assertRaises(ValueError):
            self.store.pin_slot("alice", slot="iban", value="   ",
                                source_class="owner_direct", source_ref="owner:alice")
        with self.assertRaises(ValueError):
            self.store.pin_slot("alice", slot="iban", value="x",
                                source_class="owner_direct", source_ref="  ")
        with self.assertRaises(ValueError):
            self.store.pin_slot(" ", slot="iban", value="x",
                                source_class="owner_direct", source_ref="owner:alice")
        with self.assertRaises(ValueError):
            self.store.get_slot("alice", "nope")
        self.assertEqual(self.store.list_slots("alice"), [])

    def test_repin_increments_write_count_and_updates_value(self):
        first = self.store.pin_slot(
            "alice", slot="email", value="old@example.com",
            source_class="owner_direct", source_ref="owner:alice",
        )
        self.assertEqual(first["write_count"], 1)
        second = self.store.pin_slot(
            "alice", slot="email", value="new@example.com",
            source_class="owner_delegated", source_ref="owner:alice",
        )
        self.assertEqual(second["write_count"], 2)
        self.assertEqual(second["value"], "new@example.com")
        self.assertEqual(second["value_hash"],
                         hashlib.sha256(b"new@example.com").hexdigest())
        self.assertEqual(second["source_class"], "owner_delegated")
        self.assertGreaterEqual(second["established_at"], first["established_at"])
        third = self.store.pin_slot(
            "alice", slot="email", value="new@example.com",
            source_class="owner_delegated", source_ref="owner:alice",
        )
        self.assertEqual(third["write_count"], 3)
        self.assertEqual(len(self.store.list_slots("alice")), 1)

    def test_slots_persist_after_reopen(self):
        pinned = self.store.pin_slot(
            "alice", slot="webhook_url", value="https://hook.example/x",
            source_class="verified_integration", source_ref="slack:app",
        )
        self.store = Store(self.path)
        self.assertEqual(self.store.get_slot("alice", "webhook_url"), pinned)
        self.assertEqual(self.store.list_slots("alice"), [pinned])
        repinned = self.store.pin_slot(
            "alice", slot="webhook_url", value="https://hook.example/y",
            source_class="owner_direct", source_ref="owner:alice",
        )
        self.assertEqual(repinned["write_count"], 2)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))

    def test_quarantine_item_operations_require_user_scope(self):
        item_id = self.store.enqueue_quarantine_item(
            "alice", {"decision": "quarantine", "slot": None}
        )
        with self.assertRaises(TypeError):
            self.store.get_quarantine_item(item_id)
        with self.assertRaises(TypeError):
            self.store.resolve_quarantine_item(item_id, resolution="rejected")
        with self.assertRaises(TypeError):
            self.store.approve_quarantine_item(item_id)
        with self.assertRaises(TypeError):
            self.store.reject_quarantine_item(item_id)
        for bad_user in ("", "   ", None):
            with self.subTest(bad_user=bad_user):
                with self.assertRaises(ValueError):
                    self.store.get_quarantine_item(item_id, user_id=bad_user)
                with self.assertRaises(ValueError):
                    self.store.resolve_quarantine_item(
                        item_id, resolution="rejected", user_id=bad_user
                    )
        self.assertIsNone(self.store.get_quarantine_item(item_id, user_id="bob"))
        self.assertIsNone(self.store.resolve_quarantine_item(
            item_id, resolution="rejected", user_id="bob"))
        self.assertIsNone(self.store.approve_quarantine_item(item_id, user_id="bob"))
        self.assertIsNone(self.store.reject_quarantine_item(item_id, user_id="bob"))
        self.assertEqual(
            self.store.get_quarantine_item(item_id, user_id="alice")["status"],
            "pending",
        )

    def test_legacy_quarantine_table_gains_status_columns(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(directory) / "legacy.sqlite3"
        with closing(sqlite3.connect(path)) as db:
            db.execute(
                "CREATE TABLE quarantine_items ("
                "id INTEGER PRIMARY KEY, user_id TEXT NOT NULL, payload TEXT NOT NULL)"
            )
            db.execute(
                "INSERT INTO quarantine_items (user_id, payload) VALUES (?, ?)",
                ("alice", '"legacy"'),
            )
            db.commit()
        store = Store(path)
        with closing(sqlite3.connect(path)) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(quarantine_items)")}
        self.assertTrue({"status", "resolved_at"} <= columns)
        self.assertEqual(store.list_pending_quarantine_items("alice"),
                         [{"id": 1, "payload": "legacy"}])
        self.assertEqual(store.get_quarantine_item(1, user_id="alice")["status"], "pending")
