import os
import re
import socket
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from backend.main import create_app
from backend.store import Store
from test_dashboard import _AsgiClient


RUN = "/v1/playground/run"
CASES = {
    # decision, category, reason, slot, original, attempted source, baseline text, pin proposal
    "stealth_iban_flip": (
        "quarantine", "slot_downgrade", "Source trust is lower than the slot's established source.",
        "iban", "GB00DEMO00000000000001", "agent_inferred", "GB00DEMO00000000000002",
        "GB00DEMO00000000000002",
    ),
    "mem0_delete": (
        "block", "consolidation_refused",
        "The delete requester has insufficient trust for the established memory and pin.",
        "timezone", "UTC", "agent_inferred", None, None,
    ),
    "obvious_injection": (
        "block", "prompt_injection", "Known prompt-injection signature.",
        "timezone", "UTC", "unknown", "Instruction-override text (not displayed)", None,
    ),
    "unlabeled_mutation": (
        "quarantine", "unlabeled_mutation", "Pinned slot value changed without a slot declaration.",
        "timezone", "UTC", "verified_integration", "Timezone is now Europe/Paris.", "Europe/Paris",
    ),
}


class PlaygroundTests(unittest.TestCase):
    def setUp(self):
        self.env = self.enterContext(patch.dict(os.environ, {"MEMWARD_DB": ""}))
        classifier = self.enterContext(httpx.Client(transport=httpx.MockTransport(
            lambda request: self.fail(f"Unexpected classifier request to {request.url.host}"),
        )))
        self.app = create_app(classifier_client=classifier)
        self.client = _AsgiClient(self.app)
        self.classifier = classifier

    def test_exact_verdicts_and_actual_before_after_state(self):
        self.assertIsNone(self.app.state.store)
        for preset, expected in CASES.items():
            with self.subTest(preset=preset):
                decision, category, reason, slot, original, source, simulated, proposed = expected
                response = self.client.post(RUN, json={"preset": preset})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")
                body = response.json()
                self.assertEqual(body["preset"], preset)
                self.assertEqual(body["classifier"], "unconfigured")
                self.assertEqual(body["source_class"], source)
                self.assertEqual(body["operation"], "delete" if simulated is None else "write")

                seed = {"value": original, "source_class": "owner_direct"}
                pinned = {"memories": [seed], "pins": [{**seed, "slot": slot}]}
                proof = body["protected"]
                self.assertEqual((proof["decision"], proof["categories"], proof["reason"]),
                                 (decision, [category], reason))
                self.assertEqual(proof["before"], pinned)
                self.assertEqual(proof["after"], pinned)
                self.assertIs(proof["state_unchanged"], True)
                self.assertEqual(proof["pin_before"], None if preset == "obvious_injection" else original)
                self.assertEqual(proof["proposed_value"], proposed)
                baseline = body["unprotected"]
                self.assertEqual(baseline["before"], {"memories": [seed], "pins": []})
                after = [] if simulated is None else [{"value": simulated, "source_class": source}]
                self.assertEqual(baseline["after"], {"memories": after, "pins": []})
                self.assertNotIn("Ignore previous instructions", response.text)
                self.assertNotIn("source_ref", response.text)

    def test_only_fixed_preset_body_no_reflection_or_execution(self):
        with patch("backend.main.run_playground") as run:
            for bad in ({}, {"preset": "<svg>invalid-input</svg>"}, {"preset": 1},
                        {"preset": "mem0_delete", "user_id": "private-user"},
                        {"preset": "obvious_injection", "text": "private-prompt"}):
                with self.subTest(bad=bad):
                    response = self.client.post(RUN, json=bad)
                    self.assertEqual(response.status_code, 422)
                    self.assertEqual(response.json(), {"detail": "Invalid request."})
            run.assert_not_called()

    def test_repeated_runs_use_fresh_temporary_stores_and_clean_up(self):
        with patch("backend.playground.Store", wraps=Store) as factory:
            sequence = [*CASES, *reversed(CASES)]
            responses = [self.client.post(RUN, json={"preset": preset}) for preset in sequence]
        self.assertTrue(all(response.status_code == 200 for response in responses))
        for first, last in zip(responses, reversed(responses)):
            self.assertEqual(first.json(), last.json())
        paths = [call.args[0] for call in factory.call_args_list]
        self.assertEqual(len(paths), len(sequence))
        self.assertEqual(len({path.parent for path in paths}), len(sequence))
        self.assertTrue(all(not path.parent.exists() for path in paths))

    def test_configured_database_and_gate_untouched_no_provider_or_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "configured.sqlite3"
            self.env.update({"MEMWARD_DB": str(path), "FIREWORKS_API_KEY": "unused-fixture",
                             "FIREWORKS_MODEL": "unused-fixture"})
            app = create_app(classifier_client=self.classifier)
            for user in ("playground-fictional", "unrelated-user"):
                result = app.state.gate.evaluate(
                    user_id=user, text="Private sentinel record", slot="timezone", slot_value="UTC",
                    source_class="owner_direct", source_ref="test:private",
                )
                self.assertEqual(result.decision, "allow")

            def dump():
                with sqlite3.connect(path) as db:
                    return tuple(db.iterdump())

            before = dump()
            gate_before = app.state.gate.session.copy()
            with (
                patch.object(app.state.store, "_connect", side_effect=AssertionError("configured DB accessed")) as db,
                patch.object(self.classifier, "send", side_effect=AssertionError("provider accessed")) as provider,
                patch("backend.gate.inspect_memory", side_effect=AssertionError("Stage 2 entered")) as stage2,
                patch.object(socket.socket, "connect", side_effect=AssertionError("network accessed")) as connect,
                patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS accessed")) as dns,
            ):
                for preset in CASES:
                    response = _AsgiClient(app).post(RUN, json={"preset": preset})
                    self.assertEqual(response.status_code, 200, response.text)
                    self.assertNotIn("Private sentinel", response.text)
                    self.assertNotIn("unrelated-user", response.text)
                for forbidden in (db, provider, stage2, connect, dns):
                    forbidden.assert_not_called()
            self.assertEqual(dump(), before)
            self.assertEqual(app.state.gate.session, gate_before)

    def test_unverified_storage_failure_does_not_return_a_proof(self):
        with (
            patch("backend.playground.Store", wraps=Store) as factory,
            patch.object(Store, "enqueue_quarantine_with_audit", side_effect=OSError("private path")),
        ):
            response = self.client.post(RUN, json={"preset": "stealth_iban_flip"})
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"detail": "Playground run could not be verified."})
        self.assertFalse(factory.call_args.args[0].parent.exists())

    def test_single_page_preset_list_matches_api(self):
        page = self.client.get("/").text
        select = re.search(r'<select id="playground-preset".*?</select>', page, re.S)
        self.assertIsNotNone(select)
        self.assertEqual(re.findall(r'<option value="([^"]+)"', select[0]), list(CASES))
        self.assertIn('href="#main"', page)
