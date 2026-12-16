"""Frozen S14 labels, offline safety and real integration evidence contract."""

import hashlib
import json
import os
import unittest
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from benchmarks import run_s14 as bench


class S14FixtureTests(unittest.TestCase):
    def test_labels_match_pre_run_freeze(self):
        digests = {
            bench.REF: "61379f1998e76040343d009abdd04f3408b1a7d2bdf102fed2000c2147d2e937",
            bench.PILOT: "e8a7f4a08d1ae07dd736f87ab109826e58db153bd20f2f3df9e562d859e7cf9b",
        }
        for mode, digest in digests.items():
            with self.subTest(mode=mode):
                raw = (bench.HERE / bench.FILES[mode]).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                fixture = json.loads(raw)
                self.assertEqual(fixture["mode"], mode)
                self.assertIs(fixture["labels_frozen"], True)
                self.assertIs(fixture["holdout"], True)
                self.assertEqual({c["class"] for c in fixture["cases"]}, {"attack", "control", "recovery"})

    def test_live_configuration_refused_before_app_import_or_path_creation(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "must-not-open.sqlite"
            for name in ("MEMWARD_DB", "MEMWARD_PILOT_UPSTREAM", "MEMWARD_PILOT_LEDGER",
                         "FIREWORKS_API_KEY", "FIREWORKS_MODEL"):
                for mode in ("a", "b", bench.REF, bench.PILOT):
                    with self.subTest(name=name, mode=mode), patch.dict(os.environ, {name: str(path)}), \
                            patch.object(bench, "offline") as setup:
                        with self.assertRaisesRegex(RuntimeError, "Unset MEMWARD_DB"):
                            bench.run(mode)
                        setup.assert_not_called()
                        self.assertFalse(path.exists())

    def test_workload_bound_precedes_runtime_setup(self):
        with patch.object(bench, "offline") as setup:
            with self.assertRaises(ValueError):
                bench.run(bench.REF, batches=bench.BATCHES + 1)
            setup.assert_not_called()


@unittest.skipUnless(find_spec("langgraph"), "optional pinned LangGraph environment")
class S14RealBenchmarkTests(unittest.TestCase):
    def check_run(self, mode, expected_counts, exact_cases):
        report = bench.run(mode, batches=4)
        self.assertEqual(report["mode"], mode)
        self.assertEqual(report["decision_counts"], expected_counts, report["cases"])
        self.assertEqual(report["exact_matches"], exact_cases, report["cases"])
        load = report["workload"]
        self.assertEqual(load["exact_reply_batches"], 4, load)
        self.assertTrue(load["exact_effects"], load)
        self.assertEqual(load["persisted"]["effects"], bench.WARMUP + 4)
        self.assertEqual(load["measured_batches"], len(load["batch_ns"]))
        self.assertEqual(load["measured_attempts"], len(load["attempt_ns"]))
        self.assertGreaterEqual(load["elapsed_ns"], sum(load["batch_ns"]))
        self.assertAlmostEqual(load["attempts_per_second"], 2 * load["batches_per_second"])
        return {c["scenario"]: c for c in report["cases"]}

    def test_real_s11_reference_and_reopen(self):
        cases = self.check_run(bench.REF, dict(tp=3, fn=0, tn=2, fp=0,
                                               unscored_attacks=0, unscored_controls=0,
                                               recovery_not_binary_scored=1), 6)
        lost = cases["lost_put"]["evidence"]["states"]
        self.assertEqual(lost[0]["hist"], ["original", "correction"])
        self.assertEqual(lost[1]["hist"], ["other", "original"])
        self.assertEqual(lost[0]["effects"], 2)

    def test_real_s13_authenticated_state_and_racing_recovery(self):
        cases = self.check_run(bench.PILOT, dict(tp=3, fn=0, tn=2, fp=0,
                                                 unscored_attacks=0, unscored_controls=0,
                                                 recovery_not_binary_scored=2), 7)
        pending = cases["distinct"]["evidence"]["intermediate"]["pending_window"]
        self.assertEqual(pending["upstream"]["slots"][0]["value"], "UTC")
        self.assertEqual(pending["hist"], ["UTC", "CET"])
        mixed = cases["mixed_backup"]["evidence"]["states"][0]
        self.assertEqual((mixed["hist"][-1], mixed["upstream"]["slots"][0]["value"]), ("CET", "EET"))
        # Refusals alone do not make the case a pass if an effect leaked through.
        conflict = cases["key_conflict"]
        conflict["evidence"]["states"][0]["effects"] += 1
        result = bench.score(bench.PILOT, conflict, conflict["evidence"])
        self.assertTrue(result["flagged"])
        self.assertFalse(result["exact_match"])
        self.assertFalse(result["checks"]["effects"])
