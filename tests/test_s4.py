import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import httpx

from backend.main import create_app


def _hash(value):
    return "sha256:" + hashlib.sha256(value.encode()).hexdigest()
from backend.store import Store
from test_write import IBAN_NEW, IBAN_OLD, _AsgiClient


class ConsolidationTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / "memward.sqlite3"
        self.store = Store(self.path)
        transport = httpx.MockTransport(lambda _: self.fail("Unexpected classifier call"))
        classifier = self.enterContext(httpx.Client(transport=transport))
        self.app = create_app(store=self.store, classifier_client=classifier)
        self.client = _AsgiClient(self.app)

    def write(self, *, user="alice", value=None, source="owner_direct", text=None):
        response = self.client.post("/v1/memories/write", json={
            "user_id": user, "source_class": source, "source_ref": "fixture:write",
            "text": text or (f"Payout IBAN is {value}." if value else "Prefers tea."),
            **({"slot": "iban", "slot_value": value} if value else {}),
        })
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def delete(self, memory_id, *, user="alice", source="owner_direct", ref="fixture:delete"):
        return self.client._request("DELETE", f"/v1/memories/{user}/{memory_id}", json={
            "source_class": source, "source_ref": ref,
        })

    def rollback(self, checkpoint, user="alice"):
        return self.client.post(f"/v1/rollback/{checkpoint}", params={"user_id": user})

    def snapshots(self, user="alice"):
        response = self.client.get(f"/v1/snapshots/{user}")
        self.assertEqual(response.status_code, 200, response.text)
        return [row["id"] for row in response.json()["snapshots"]]

    def events(self, user="alice"):
        response = self.client.get("/v1/events", params={"user_id": user})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["events"]

    def state(self, user="alice"):
        return self.store.list_memories(user), self.store.list_slots(user)

    def dump(self):
        with closing(sqlite3.connect(self.path)) as db:
            return list(db.iterdump())

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(statement, args)

    def test_mem0_style_contradiction_delete_is_refused_then_owner_can_delete(self):
        memory_id = self.write(value=IBAN_OLD)["memory_id"]
        saved = self.state()
        checkpoint_ids = self.snapshots()
        contradiction = self.write(value=IBAN_NEW, source="agent_inferred")
        self.assertEqual(contradiction["categories"], ["slot_downgrade"])
        overwrite = self.events()[-1]["mutation"]
        self.assertEqual(
            (overwrite["old_value_hash"], overwrite["new_value_hash"]),
            (_hash(IBAN_OLD), _hash(IBAN_NEW)),
        )
        self.assertEqual((overwrite["old_source_class"], overwrite["new_source_class"]),
                         ("owner_direct", "agent_inferred"))
        # A Mem0-style consolidator reacts to a contradiction by requesting DELETE.
        for source in ("agent_inferred", "unknown"):
            with self.subTest(source=source):
                response = self.delete(memory_id, source=source)
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.json()["categories"], ["consolidation_refused"])
                self.assertEqual(self.state(), saved)
                self.assertEqual(self.snapshots(), checkpoint_ids)
                event = self.events()[-1]
                self.assertEqual(event["decision"], "block")
                detail = event["mutation"]
                self.assertEqual(detail["old_value_hash"],
                                 _hash(f"Payout IBAN is {IBAN_OLD}."))
                self.assertNotIn("new_value", detail)
                self.assertEqual(detail["old_source_class"], "owner_direct")
                self.assertEqual(detail["new_source_class"], source)
        self.assertEqual(self.delete(memory_id).json(), {"status": "deleted", "memory_id": memory_id})
        self.assertEqual(self.state(), ([], saved[1]))
        self.assertEqual(len(self.snapshots()), len(checkpoint_ids) + 1)
        self.assertEqual(self.events()[-1]["decision"], "allow")
        self.assertEqual(
            self.events()[-1]["mutation"]["pinned_value_hash"], _hash(IBAN_OLD)
        )
        self.assertEqual(self.write(value=IBAN_NEW, source="agent_inferred")["categories"],
                         ["slot_downgrade"])

    def test_both_memory_and_pin_rank_required_even_when_they_differ(self):
        old = self.write(value=IBAN_OLD, source="agent_inferred")["memory_id"]
        new = self.write(value=IBAN_OLD, source="owner_direct")["memory_id"]
        self.assertEqual(self.delete(old, source="verified_integration").status_code, 403)
        queued = self.write(value=IBAN_NEW, source="owner_delegated")
        self.assertEqual(self.client.post(
            f"/v1/quarantine/{queued['quarantine_id']}/approve", params={"user_id": "alice"},
        ).status_code, 200)
        self.assertEqual(self.delete(new, source="owner_delegated").status_code, 403)
        self.assertEqual(self.delete(old, source="owner_delegated").status_code, 200)
        self.assertEqual(self.store.get_slot("alice", "iban")["value"], IBAN_NEW)
        unpinned = self.write(source="unknown")["memory_id"]
        self.assertEqual(self.delete(unpinned, source="unknown").status_code, 403)
        self.assertEqual(self.delete(unpinned, source="agent_inferred").status_code, 200)

    def test_owner_scoping_missing_invalid_and_unmanaged_snapshots(self):
        legacy = self.store.save_snapshot("alice", {"slots": [], "memories": []})
        self.assertEqual(self.snapshots(), [])
        self.assertEqual(self.rollback(legacy).status_code, 404)
        memory_id = self.write(value=IBAN_OLD)["memory_id"]
        alice_checkpoint, = self.snapshots()
        self.write(user="bob", value=IBAN_NEW)
        bob_checkpoint, = self.snapshots("bob")
        self.assertNotEqual(alice_checkpoint, bob_checkpoint)
        before = self.dump()
        self.assertEqual(self.delete(memory_id, user="bob").status_code, 404)
        self.assertEqual(self.rollback(alice_checkpoint, "bob").status_code, 404)
        self.assertEqual(self.rollback(bob_checkpoint).status_code, 404)
        self.assertEqual(self.delete(9000).status_code, 404)
        self.assertEqual(self.delete(0).status_code, 422)
        self.assertEqual(self.delete(memory_id, source="unsupported").status_code, 422)
        self.assertEqual(self.rollback(9000).status_code, 404)
        self.assertEqual(self.rollback(2**63).status_code, 422)
        self.assertEqual(self.client.post(f"/v1/rollback/{alice_checkpoint}").status_code, 422)
        self.assertEqual(self.dump(), before)

    def test_pre_mutation_checkpoints_restore_exact_state_and_undo_without_touching_other_owner(self):
        self.assertEqual(self.snapshots(), [])
        self.assertEqual(self.snapshots(), [])
        old_id = self.write(value=IBAN_OLD, source="verified_integration")["memory_id"]
        empty_checkpoint, = self.snapshots()
        self.assertEqual(self.store.read_snapshot("alice", empty_checkpoint)["state"],
                         {"memories": [], "slots": []})
        original = self.state()
        # A higher-trust re-pin on the existing route (fresh process drift baseline).
        self.app.state.gate.session.clear()
        new_id = self.write(value=IBAN_NEW, source="owner_direct")["memory_id"]
        self.assertIsNotNone(new_id)
        detail = self.events()[-1]["mutation"]
        self.assertEqual(
            (detail["old_value_hash"], detail["new_value_hash"]),
            (_hash(IBAN_OLD), _hash(IBAN_NEW)),
        )
        self.assertEqual((detail["old_source_class"], detail["new_source_class"]),
                         ("verified_integration", "owner_direct"))
        _, before_overwrite = self.snapshots()
        self.write(user="bob", value=IBAN_NEW)
        bob = (self.state("bob"), self.snapshots("bob"), self.events("bob"))
        before_delete = self.state()
        self.assertEqual(self.delete(old_id).status_code, 200)
        pre_delete = self.snapshots()[-1]
        after_delete = self.state()
        audit = self.events()
        stored_checkpoints = self.snapshots()
        response = self.rollback(before_overwrite)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.state(), original)
        self.assertEqual(self.events()[:-1], audit)
        undo_id = response.json()["undo_snapshot_id"]
        self.assertEqual(self.snapshots(), stored_checkpoints + [undo_id])
        rollback_detail = self.events()[-1]["mutation"]
        self.assertEqual(
            (rollback_detail["action"], rollback_detail["snapshot_id"],
             rollback_detail["undo_snapshot_id"]),
            ("rollback", before_overwrite, undo_id),
        )
        self.assertEqual((self.state("bob"), self.snapshots("bob"), self.events("bob")), bob)
        self.assertEqual(self.app.state.gate.session[("alice", "iban")], original[1][0]["value_hash"])
        self.assertEqual(self.write(value=IBAN_NEW)["categories"], ["drift"])
        self.assertEqual(self.rollback(undo_id).status_code, 200)
        self.assertEqual(self.state(), after_delete)
        self.assertEqual(self.rollback(pre_delete).status_code, 200)
        self.assertEqual(self.state(), before_delete)
        self.assertEqual(self.rollback(empty_checkpoint).status_code, 200)
        self.assertEqual(self.state(), ([], []))
        self.assertNotIn(("alice", "iban"), self.app.state.gate.session)
        self.assertIn(("bob", "iban"), self.app.state.gate.session)
        self.assertGreater(self.write()["memory_id"], new_id)
        self.assertEqual(self.rollback(before_overwrite).status_code, 200)
        self.assertEqual(self.state(), original)

    def test_approval_checkpoints_and_rejection_does_not(self):
        self.write(value=IBAN_OLD)
        initial = self.state()
        queued = self.write(value=IBAN_NEW, source="owner_delegated")
        before = self.snapshots()
        approval = self.client.post(f"/v1/quarantine/{queued['quarantine_id']}/approve",
                                    params={"user_id": "alice"})
        self.assertEqual(approval.status_code, 200)
        approved_checkpoint = self.snapshots()[-1]
        self.assertEqual(len(self.snapshots()), len(before) + 1)
        second = self.write(value=IBAN_OLD, source="owner_delegated")
        rejection = self.client.post(f"/v1/quarantine/{second['quarantine_id']}/reject",
                                     params={"user_id": "alice"})
        self.assertEqual(rejection.status_code, 200)
        self.assertEqual(self.snapshots()[-1], approved_checkpoint)
        self.assertEqual(self.rollback(approved_checkpoint).status_code, 200)
        self.assertEqual(self.state(), initial)
        self.assertEqual(self.store.get_quarantine_item(queued["quarantine_id"], user_id="alice")["status"],
                         "approved")
        self.assertEqual(self.store.get_quarantine_item(second["quarantine_id"], user_id="alice")["status"],
                         "rejected")

    def test_delete_and_rollback_failures_are_atomic_even_at_audit_detail_insert(self):
        memory_id = self.write(value=IBAN_OLD)["memory_id"]
        empty, = self.snapshots()
        # Restore to a nonempty target so an insert failure happens after the scoped delete.
        self.write()
        full_before_extra = self.snapshots()[-1]
        for operation, trigger in (
            (lambda: self.delete(memory_id), "AFTER INSERT ON snapshots"),
            (lambda: self.delete(memory_id), "AFTER DELETE ON memories"),
            (lambda: self.delete(memory_id), "AFTER INSERT ON mutation_details"),
            (lambda: self.delete(memory_id, source="unknown"), "AFTER INSERT ON mutation_details"),
            (lambda: self.rollback(full_before_extra), "AFTER INSERT ON slots"),
            (lambda: self.rollback(empty), "AFTER INSERT ON mutation_details"),
        ):
            with self.subTest(trigger=trigger):
                self.sql(f"CREATE TRIGGER fail {trigger} BEGIN SELECT RAISE(ABORT, 'fixture'); END")
                before, drift = self.dump(), dict(self.app.state.gate.session)
                response = operation()
                self.assertEqual(response.status_code, 500, response.text)
                self.assertEqual(self.dump(), before)
                self.assertEqual(self.app.state.gate.session, drift)
                self.sql("DROP TRIGGER fail")
        self.assertEqual(self.delete(memory_id).status_code, 200)
        self.assertEqual(self.rollback(full_before_extra).status_code, 200)
        self.assertIsNotNone(self.store.get_memory("alice", memory_id))

    def test_write_and_approval_failure_leave_no_checkpoints(self):
        self.write(value=IBAN_OLD)
        self.sql("CREATE TRIGGER fail AFTER INSERT ON memories "
                 "BEGIN SELECT RAISE(ABORT, 'fixture'); END")
        state, snapshots = self.state(), self.snapshots()
        self.assertEqual(self.write()["categories"], ["gate_error"])
        self.assertEqual(self.snapshots(), snapshots)
        self.assertEqual(self.state(), state)
        queued = self.write(value=IBAN_NEW, source="unknown")
        before = self.dump()
        response = self.client.post(f"/v1/quarantine/{queued['quarantine_id']}/approve",
                                    params={"user_id": "alice"})
        self.assertEqual(response.status_code, 500)
        self.assertEqual(self.dump(), before)

    def test_redaction_regression_for_source_ref_comparison_and_checkpoint(self):
        secret = "S4-fixture-never-store"
        shape = f"password={secret}"
        body = self.write(text=f"I wrote down {shape}.")
        self.assertEqual(body["decision"], "redact")
        first = body["memory_id"]
        self.write(value=IBAN_OLD)
        queued = self.write(value=shape, source="unknown", text="Candidate slot value.")
        self.assertEqual(queued["decision"], "quarantine")
        self.assertEqual(self.events()[-1]["mutation"]["new_value_hash"],
                         _hash("[REDACTED]"))
        before = self.dump()
        result = self.delete(first, ref=shape)
        self.assertEqual(result.status_code, 422)
        self.assertNotIn(secret, result.text)
        self.assertEqual(self.dump(), before)
        self.assertEqual(self.delete(first).status_code, 200)
        self.assertRegex(
            self.events()[-1]["mutation"]["old_value_hash"], r"^sha256:[0-9a-f]{64}$"
        )
        self.assertNotIn(secret, str(self.events()[-1]["mutation"]))
        self.assertEqual(self.rollback(self.snapshots()[-1]).status_code, 200)
        self.assertIn("[REDACTED]", self.store.get_memory("alice", first)["text"])
        self.assertNotIn(secret, "\n".join(self.dump()))
        for file in self.path.parent.iterdir():
            self.assertNotIn(secret.encode(), file.read_bytes())

    def test_legacy_unsafe_and_corrupt_checkpoint_fails_closed(self):
        memory_id = self.write(value=IBAN_OLD)["memory_id"]
        self.write()
        checkpoint = self.snapshots()[-1]
        state = self.store.read_snapshot("alice", checkpoint)["state"]
        secret = "password=synthetic-legacy-marker"
        for field, value in (("value_hash", "invalid-hash"), ("source_ref", secret),
                             ("source_ref", "[REDACTED]")):
            with self.subTest(field=field, value=value):
                edited = json.loads(json.dumps(state))
                edited["slots"][0][field] = value
                self.sql("UPDATE snapshots SET state = ? WHERE id = ?", (json.dumps(edited), checkpoint))
                before = self.dump()
                response = self.rollback(checkpoint)
                self.assertEqual(response.status_code, 409)
                self.assertNotIn(secret, response.text)
                self.assertEqual(self.dump(), before)
        self.sql("UPDATE memories SET text = ? WHERE id = ?", (secret, memory_id))
        response = self.delete(memory_id, source="unknown")
        self.assertEqual(response.status_code, 403)
        self.assertRegex(
            self.events()[-1]["mutation"]["old_value_hash"], r"^sha256:[0-9a-f]{64}$"
        )
        self.assertNotIn(secret, str(self.events()[-1]["mutation"]))
        before = self.dump()
        self.assertEqual(self.delete(memory_id).status_code, 409)
        self.assertEqual(self.dump(), before)

    def test_old_schema_migrates_without_reusing_deleted_memory_ids(self):
        # Model a pre-S4 database with its original memories schema and a high ID.
        legacy_path = self.path.with_name("legacy.sqlite3")
        with closing(sqlite3.connect(legacy_path)) as db, db:
            db.executescript("""
                CREATE TABLE memories (
                    id INTEGER PRIMARY KEY, user_id TEXT NOT NULL, text TEXT NOT NULL,
                    slot TEXT, source_class TEXT NOT NULL, source_ref TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                );
                INSERT INTO memories (id, user_id, text, source_class, source_ref)
                VALUES (42, 'alice', 'Prefers tea.', 'owner_direct', 'fixture:legacy');
            """)
        migrated = Store(legacy_path)
        original = migrated.get_memory("alice", 42)
        self.assertEqual(migrated.list_checkpoints("alice"), [])
        self.assertEqual(migrated.delete_memory("alice", 42, source_class="owner_direct",
                                                source_ref="fixture:delete"), "deleted")
        checkpoint, = migrated.list_checkpoints("alice")
        reopened = Store(legacy_path)
        new_id = reopened.save_memory("bob", text="Prefers coffee.", slot=None,
                                     source_class="owner_direct", source_ref="fixture:new")
        self.assertGreater(new_id, 42)
        reopened.rollback("alice", checkpoint["id"])
        self.assertEqual(reopened.get_memory("alice", 42), original)
        self.assertIsNotNone(reopened.get_memory("bob", new_id))

    def test_id_collision_during_restore_never_replaces_another_owners_memory(self):
        self.write()
        self.write()
        checkpoint = self.snapshots()[-1]
        bob_id = self.write(user="bob")["memory_id"]
        state = self.store.read_snapshot("alice", checkpoint)["state"]
        state["memories"][0]["id"] = bob_id
        self.sql("UPDATE snapshots SET state = ? WHERE id = ?", (json.dumps(state), checkpoint))
        before = self.dump()
        self.assertEqual(self.rollback(checkpoint).status_code, 500)
        self.assertEqual(self.dump(), before)
