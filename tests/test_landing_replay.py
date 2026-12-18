"""Offline parity and isolation checks for the generated Worker fixture."""

import json
import socket
import unittest
from unittest.mock import patch

from backend.playground import _INJECTION, _PRESETS, Store, run_playground
from landing.generate_playground import OUTPUT, PRESETS, public_result, render_module


class LandingReplayTests(unittest.TestCase):
    def test_exact_engine_parity_fresh_sqlite_and_no_network(self):
        self.assertEqual(PRESETS, tuple(_PRESETS))
        with (
            patch("backend.playground.Store", wraps=Store) as factory,
            patch("backend.gate.inspect_memory", side_effect=AssertionError("Stage 2 entered")) as model,
            patch.object(socket.socket, "connect", side_effect=AssertionError("network accessed")) as network,
            patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS accessed")) as dns,
        ):
            generated = render_module()
            self.assertEqual(render_module(), generated)
            self.assertEqual(OUTPUT.read_bytes(), generated.encode("utf-8"))
            frozen = json.loads(generated.split("export default ", 1)[1].removesuffix(";\n"))
            self.assertEqual(frozen, {preset: run_playground(preset) for preset in PRESETS})
            for forbidden in (model, network, dns):
                forbidden.assert_not_called()

        directories = [call.args[0].parent for call in factory.call_args_list]
        self.assertEqual(len(directories), 3 * len(PRESETS))
        self.assertEqual(len(set(directories)), len(directories))
        self.assertTrue(all(not directory.exists() for directory in directories))
        for private in (_INJECTION, "source_ref", "user_id", "memory_id", "quarantine_id", "playground-fictional"):
            self.assertNotIn(private, generated)

    def test_unreviewed_display_value_fails_closed(self):
        result = run_playground("stealth_iban_flip")
        result["protected"]["proposed_value"] = "Non-public sentinel value"
        with self.assertRaises(ValueError):
            public_result(result)
