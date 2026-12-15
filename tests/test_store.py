import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from backend.store import Store


class StoreTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "memward.sqlite3"
        self.store = Store(self.path)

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
