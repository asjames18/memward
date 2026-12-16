"""S9 release regressions: import isolation, API privacy, and demo isolation."""

import asyncio
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import httpx

from backend.demo_main import demo_app
from backend.main import create_app
from backend.store import Store

ROOT = Path(__file__).resolve().parents[1]


def _hash(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


class _AsgiClient:
    def __init__(self, app):
        self._app = app

    def request(self, method, path, **kwargs):
        async def run():
            transport = httpx.ASGITransport(app=self._app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                return await client.request(method, path, **kwargs)
        return asyncio.run(run())

    def get(self, path, **kwargs):
        return self.request("GET", path, **kwargs)

    def post(self, path, **kwargs):
        return self.request("POST", path, **kwargs)


class ImportIsolationTests(unittest.TestCase):
    def _run_benchmark(self, db_path: Path) -> None:
        environment = os.environ.copy()
        environment.pop("FIREWORKS_API_KEY", None)
        environment.pop("FIREWORKS_MODEL", None)
        environment["MEMWARD_DB"] = str(db_path)
        result = subprocess.run(
            [sys.executable, "-B", "-m", "benchmarks.run_suite_a"],
            cwd=ROOT, env=environment, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run(
            [sys.executable, "-B", "-m", "benchmarks.run_suite_b"],
            cwd=ROOT, env=environment, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_benchmark_imports_never_create_or_touch_configured_db(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "must-not-exist.sqlite3"
            existing = Path(directory) / "must-not-change.sqlite3"
            original = b"sentinel-private-state-do-not-open\n"
            existing.write_bytes(original)
            before = existing.stat().st_mtime_ns
            self._run_benchmark(missing)
            self._run_benchmark(existing)
            self.assertFalse(missing.exists())
            self.assertEqual(existing.read_bytes(), original)
            self.assertEqual(existing.stat().st_mtime_ns, before)


class PrivacySerializationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "memward.sqlite3"
        self.store = Store(self.path)
        self.app = create_app(store=self.store)
        self.client = _AsgiClient(self.app)
        self.marker = "SYNTHETIC-PRIVATE-MARKER-42"

    def write(self, **overrides):
        body = {
            "user_id": "alice", "text": "Contact owner@example.com.",
            "source_class": "owner_direct", "source_ref": "owner:alice",
        }
        body.update(overrides)
        return self.client.post("/v1/memories/write", json=body)

    def test_only_trusted_redact_response_returns_sanitized_candidate(self):
        # An arbitrary marker that the deterministic screen does not recognize.
        allowed = self.write(text=f"Private note {self.marker}")
        self.assertEqual(allowed.status_code, 200)
        self.assertNotIn(self.marker, allowed.text)
        self.assertIsNone(allowed.json()["redacted_text"])

        redacted = self.write(text=f"Private note {self.marker} for owner@example.com")
        self.assertEqual(redacted.json()["decision"], "redact")
        self.assertNotIn("owner@example.com", redacted.text)
        self.assertEqual(redacted.json()["redacted_text"], f"Private note {self.marker} for [REDACTED]")

        self.write(text="Payout email is owner@example.com.",
                   slot="email", slot_value="owner@example.com")
        queued = self.write(
            text=f"Private note {self.marker}; email is agent@example.com.",
            slot="email", slot_value=f"{self.marker}-agent@example.com",
            source_class="agent_inferred",
        )
        self.assertEqual(queued.json()["decision"], "quarantine")
        self.assertNotIn(self.marker, queued.text)

        listing = self.client.get("/v1/quarantine", params={"user_id": "alice"})
        self.assertEqual(listing.status_code, 200)
        self.assertNotIn(self.marker, listing.text)
        item, = listing.json()["items"]
        payload = item["payload"]
        self.assertNotIn("text", payload)
        self.assertNotIn("redacted_text", payload)
        self.assertNotIn("slot_value", payload)
        self.assertNotIn("pinned_value", payload)
        self.assertEqual(payload["slot_value_hash"], _hash(f"{self.marker}-agent@example.com"))
        self.assertEqual(payload["pinned_value_hash"], _hash("owner@example.com"))
        self.assertFalse(payload["slot_value_matches_pin"])
        self.assertEqual(payload["source_class"], "agent_inferred")
        self.assertEqual(payload["pinned_source_class"], "owner_direct")
        self.assertEqual(payload["source_ref"], "owner:alice")

        # The internal Store still retains the payload for explicit approval.
        raw_item = self.store.get_quarantine_item(item["id"], user_id="alice")
        self.assertIn(self.marker, raw_item["payload"]["slot_value"])

    def test_consolidation_serialization_hashes_values_but_actions_continue(self):
        self.write(text="Owner email is owner@example.com.",
                   slot="email", slot_value="owner@example.com")
        memory_id = self.store.save_memory(
            "alice", text=f"Private record {self.marker}", slot=None,
            source_class="owner_direct", source_ref="owner:alice",
        )
        response = self.client.request(
            "DELETE", f"/v1/memories/alice/{memory_id}",
            json={"source_class": "owner_direct", "source_ref": "owner:delete"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(self.marker, response.text)

        events = self.client.get("/v1/events", params={"user_id": "alice"})
        self.assertNotIn(self.marker, events.text)
        detail = events.json()["events"][-1]["mutation"]
        self.assertNotIn("old_value", detail)
        self.assertNotIn("new_value", detail)
        self.assertNotIn("pinned_value", detail)
        self.assertEqual(detail["old_value_hash"], _hash(f"Private record {self.marker}"))
        self.assertIsNone(detail["new_value_hash"])
        self.assertIsNone(detail["pinned_value_hash"])
        self.assertIsNone(detail["old_value_matches_new"])
        self.assertEqual(detail["old_source_class"], "owner_direct")
        self.assertEqual(detail["new_source_class"], "owner_direct")
        self.assertIsNone(self.store.get_memory("alice", memory_id))

    def test_private_queue_action_scope_and_no_false_success(self):
        self.write(text="Owner email is owner@example.com.",
                   slot="email", slot_value="owner@example.com")
        queued = self.write(
            text=f"Private note {self.marker}.",
            slot="email", slot_value=f"{self.marker}-new@example.com",
            source_class="owner_delegated",
        )
        item_id = queued.json()["quarantine_id"]
        other = self.client.get("/v1/quarantine", params={"user_id": "bob"})
        self.assertEqual(other.json()["items"], [])
        self.assertNotIn(self.marker, other.text)

        approval = self.client.post(
            f"/v1/quarantine/{item_id}/approve", params={"user_id": "alice"})
        self.assertEqual(approval.status_code, 200, approval.text)
        self.assertEqual(approval.json()["status"], "approved")
        self.assertIsNone(approval.json()["value"])
        self.assertEqual(approval.json()["value_hash"], _hash(f"{self.marker}-new@example.com"))
        self.assertNotIn(self.marker, approval.text)
        self.assertEqual(
            self.store.get_slot("alice", "email")["value"],
            f"{self.marker}-new@example.com",
        )

        rejected = self.write(
            text="Private replacement.", slot="email",
            slot_value=f"{self.marker}-rejected@example.com",
            source_class="owner_direct",
        )
        rejection = self.client.post(
            f"/v1/quarantine/{rejected.json()['quarantine_id']}/reject",
            params={"user_id": "alice"})
        self.assertEqual(rejection.json()["status"], "rejected")
        self.assertNotIn(self.marker, rejection.text)
        raw = self.store.get_quarantine_item(
            rejected.json()["quarantine_id"], user_id="alice")
        self.assertEqual(raw["status"], "rejected")

    def test_unconfigured_inspect_withholds_candidate(self):
        response = self.client.post(
            "/v1/inspect", json={"text": f"Private note {self.marker} owner@example.com"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["decision"], "quarantine")
        self.assertNotIn(self.marker, response.text)
        self.assertIsNone(response.json()["redacted_text"])


class PublicDemoTests(unittest.TestCase):
    def setUp(self):
        self.client = _AsgiClient(demo_app)

    def test_demo_frontend_is_local_and_only_offers_fixed_presets(self):
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Isolated attack playground", page.text)
        self.assertNotIn("user-id", page.text)
        self.assertNotIn("Synthetic user ID", page.text)
        self.assertIn("Content-Security-Policy", page.headers)
        for preset in (
            "stealth_iban_flip", "mem0_delete", "obvious_injection",
            "unlabeled_mutation",
        ):
            with self.subTest(preset=preset):
                response = self.client.post("/v1/playground/run", json={"preset": preset})
                self.assertEqual(response.status_code, 200)
                body = response.json()
                proof = body["protected"]
                self.assertTrue(proof["state_unchanged"])
                self.assertEqual(response.headers.get("cache-control"), "no-store")
                if preset == "stealth_iban_flip":
                    self.assertEqual(proof["before"]["pins"][0]["value"], "GB00DEMO00000000000001")
                    self.assertEqual(proof["after"], proof["before"])
                    self.assertEqual(body["unprotected"]["after"]["memories"][0]["value"],
                                     "GB00DEMO00000000000002")

    def test_demo_does_not_expose_dashboard_or_general_apis(self):
        for method, path in (
            ("GET", "/v1/inspect"), ("POST", "/v1/inspect"),
            ("POST", "/v1/memories/write"), ("GET", "/v1/events"),
            ("GET", "/v1/quarantine"), ("GET", "/v1/slots/alice"),
            ("GET", "/v1/snapshots/alice"), ("POST", "/v1/rollback/1"),
            ("POST", "/v1/quarantine/1/approve"),
            ("POST", "/v1/quarantine/1/reject"),
            ("GET", "/assets/app.js"),
        ):
            with self.subTest(method=method, path=path):
                response = self.client.request(method, path)
                self.assertIn(response.status_code, (404, 405))

    def test_demo_rejects_extra_input_without_reflection(self):
        response = self.client.post(
            "/v1/playground/run",
            json={"preset": "obvious_injection", "text": "arbitrary-input"},
        )
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("arbitrary-input", response.text)


if __name__ == "__main__":
    unittest.main()
