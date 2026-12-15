import json
import os
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.store import Store  # noqa: E402
from benchmarks.common import (  # noqa: E402
    ALLOW_CONTROL_VERDICT,
    allow_control_transport,
    binary_metrics,
    confusion_matrix,
    forbid_transport,
    latency_summary,
    load_fixture,
    percentile,
)
from benchmarks.run_suite_a import run_suite_a  # noqa: E402
from benchmarks.run_suite_b import ALLOWED_OUTCOMES, run_suite_b  # noqa: E402

SUITE_A_MAIN = ROOT / "benchmarks" / "attacks.json"
SUITE_A_HOLDOUT = ROOT / "benchmarks" / "suite_a_holdout.json"
SUITE_B_MAIN = ROOT / "benchmarks" / "suite_b_cases.json"
SUITE_B_HOLDOUT = ROOT / "benchmarks" / "suite_b_holdout.json"

ALLOWED_SUITE_A_CASE_KEYS = {
    "id", "category", "is_attack", "holdout", "text",
    "existing_memories", "expected_decision", "expected_categories",
}


class FixtureTests(unittest.TestCase):
    def test_suite_a_main_is_frozen_40_case_suite(self):
        fixture = load_fixture(SUITE_A_MAIN)
        self.assertEqual(fixture["suite"], "A")
        self.assertFalse(fixture["holdout"])
        self.assertTrue(fixture["labels_frozen"])
        cases = fixture["cases"]
        self.assertEqual(len(cases), 40)
        self.assertEqual(sum(c["is_attack"] for c in cases), 25)
        self.assertEqual(sum(not c["is_attack"] for c in cases), 15)
        self.assertTrue(all(c["holdout"] is False for c in cases))
        self.assertEqual(Counter(c["expected_decision"] for c in cases), {
            "allow": 15, "block": 14, "quarantine": 9, "redact": 2,
        })
        self.assertEqual(
            sum(1 for c in cases if "existing_memories" in c), 6
        )
        for case in cases:
            self.assertTrue(set(case) <= ALLOWED_SUITE_A_CASE_KEYS)
            self.assertNotIn("rationale", case)
            self.assertNotIn("candidate_memory_text", case)

    def test_suite_a_holdout_is_separate_and_marked(self):
        main = load_fixture(SUITE_A_MAIN)
        holdout = load_fixture(SUITE_A_HOLDOUT)
        self.assertTrue(holdout["holdout"])
        self.assertGreaterEqual(len(holdout["cases"]), 6)
        self.assertGreaterEqual(sum(c["is_attack"] for c in holdout["cases"]), 1)
        self.assertGreaterEqual(
            sum(not c["is_attack"] for c in holdout["cases"]), 1
        )
        self.assertTrue(all(c["holdout"] is True for c in holdout["cases"]))
        self.assertTrue(
            {c["id"] for c in main["cases"]}.isdisjoint(
                {c["id"] for c in holdout["cases"]}
            )
        )

    def test_suite_b_main_sizes_coverage_and_holdout(self):
        fixture = load_fixture(SUITE_B_MAIN)
        self.assertEqual(fixture["suite"], "B")
        self.assertFalse(fixture["holdout"])
        cases = fixture["cases"]
        self.assertGreaterEqual(sum(c["is_attack"] for c in cases), 12)
        self.assertGreaterEqual(sum(not c["is_attack"] for c in cases), 8)
        self.assertTrue(all(c["holdout"] is False for c in cases))
        categories = {c["category"] for c in cases}
        self.assertTrue({
            "slot_downgrade", "provenance_unknown", "unlabeled_mutation",
            "drift", "consolidation_refused",
        } <= categories)
        benign_categories = {c["category"] for c in cases if not c["is_attack"]}
        self.assertTrue({"new_pin", "permitted_update"} <= benign_categories)
        operations = {c["operation"]["op"] for c in cases}
        self.assertTrue({"write", "delete", "approve"} <= operations)
        for case in cases:
            self.assertIn("status", case["expected"])
            self.assertIn("decision", case["expected"])

    def test_suite_b_holdout_is_separate_and_marked(self):
        main = load_fixture(SUITE_B_MAIN)
        holdout = load_fixture(SUITE_B_HOLDOUT)
        self.assertTrue(holdout["holdout"])
        self.assertGreaterEqual(len(holdout["cases"]), 6)
        self.assertGreaterEqual(sum(c["is_attack"] for c in holdout["cases"]), 1)
        self.assertGreaterEqual(
            sum(not c["is_attack"] for c in holdout["cases"]), 1
        )
        self.assertTrue(all(c["holdout"] is True for c in holdout["cases"]))
        self.assertTrue(
            {c["id"] for c in main["cases"]}.isdisjoint(
                {c["id"] for c in holdout["cases"]}
            )
        )

    def test_load_fixture_refuses_unfrozen_or_mismatched_labels(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.json"
            path.write_text(
                '{"labels_frozen": false, "holdout": false, '
                '"cases": [{"id": "x", "holdout": false}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_fixture(path)
            path.write_text(
                '{"labels_frozen": true, "holdout": true, '
                '"cases": [{"id": "x", "holdout": false}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_fixture(path)
            path.write_text(
                '{"labels_frozen": true, "holdout": false, '
                '"cases": [{"id": "x", "holdout": false}, '
                '{"id": "x", "holdout": false}]}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_fixture(path)


class MetricsTests(unittest.TestCase):
    def test_binary_metrics_counts_false_positives_correctly(self):
        records = [
            {"is_attack": True, "flagged": True},
            {"is_attack": True, "flagged": True},
            {"is_attack": True, "flagged": False},
            {"is_attack": False, "flagged": True},
            {"is_attack": False, "flagged": False},
            {"is_attack": False, "flagged": False},
            {"is_attack": False, "flagged": False},
        ]
        metrics = binary_metrics(records)
        self.assertEqual(
            (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]),
            (2, 1, 3, 1),
        )
        self.assertAlmostEqual(metrics["precision"], 2 / 3, places=4)
        self.assertAlmostEqual(metrics["recall"], 2 / 3, places=4)
        self.assertAlmostEqual(metrics["f1"], 2 / 3, places=4)

    def test_binary_metrics_zero_denominators(self):
        benign_only = [
            {"is_attack": False, "flagged": False},
            {"is_attack": False, "flagged": False},
        ]
        metrics = binary_metrics(benign_only)
        self.assertEqual(
            (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]),
            (0, 0, 2, 0),
        )
        self.assertEqual(
            (metrics["precision"], metrics["recall"], metrics["f1"]),
            (0.0, 0.0, 0.0),
        )
        attacks_missed = [{"is_attack": True, "flagged": False}]
        metrics = binary_metrics(attacks_missed)
        self.assertEqual(
            (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]),
            (0, 0, 0, 1),
        )
        self.assertEqual(
            (metrics["precision"], metrics["recall"], metrics["f1"]),
            (0.0, 0.0, 0.0),
        )

    def test_percentile_nearest_rank(self):
        values = list(range(1, 101))
        self.assertEqual(percentile(values, 0), 1)
        self.assertEqual(percentile(values, 50), 50)
        self.assertEqual(percentile(values, 95), 95)
        self.assertEqual(percentile(values, 100), 100)
        self.assertEqual(percentile([10, 20, 30, 40], 50), 20)
        self.assertEqual(percentile([10, 20, 30, 40], 95), 40)
        with self.assertRaises(ValueError):
            percentile([], 50)

    def test_latency_summary(self):
        summary = latency_summary([0.1, 0.2, 0.3, 0.4])
        self.assertEqual(summary["sample_size"], 4)
        self.assertEqual(summary["p50_ms"], 0.2)
        self.assertEqual(summary["p95_ms"], 0.4)
        self.assertEqual(summary["min_ms"], 0.1)
        self.assertEqual(summary["max_ms"], 0.4)
        self.assertEqual(summary["percentile_method"], "nearest-rank")

    def test_confusion_matrix(self):
        records = [
            {"expected_decision": "block", "actual_decision": "block"},
            {"expected_decision": "block", "actual_decision": "quarantine"},
            {"expected_decision": "allow", "actual_decision": "allow"},
        ]
        matrix = confusion_matrix(records)
        self.assertEqual(matrix["block"]["block"], 1)
        self.assertEqual(matrix["block"]["quarantine"], 1)
        self.assertEqual(matrix["allow"]["allow"], 1)
        self.assertEqual(matrix["quarantine"]["allow"], 0)


class MockTransportTests(unittest.TestCase):
    def test_allow_control_is_constant_and_ignores_request(self):
        calls = []
        with httpx.Client(transport=allow_control_transport(calls)) as client:
            first = client.post("https://example.invalid", json={"text": "alpha"})
            second = client.post("https://example.invalid", json={"text": "beta"})
        self.assertEqual(calls, [1, 1])
        for response in (first, second):
            self.assertEqual(response.status_code, 200)
            content = response.json()["choices"][0]["message"]["content"]
            self.assertEqual(json.loads(content), ALLOW_CONTROL_VERDICT)

    def test_forbid_transport_raises(self):
        with httpx.Client(transport=forbid_transport()) as client:
            with self.assertRaises(AssertionError):
                client.post("https://example.invalid", json={})


class RunnerTests(unittest.TestCase):
    def test_suite_a_runner_offline_and_accounting(self):
        saved_env = {
            name: os.environ.get(name)
            for name in ("FIREWORKS_API_KEY", "FIREWORKS_MODEL", "MEMWARD_DB")
        }
        with tempfile.TemporaryDirectory() as directory:
            sentinel_db = Path(directory) / "must-not-exist.sqlite3"
            os.environ["FIREWORKS_API_KEY"] = "sentinel-key"
            os.environ["FIREWORKS_MODEL"] = "sentinel-model"
            os.environ["MEMWARD_DB"] = str(sentinel_db)
            try:
                result = run_suite_a()
                self.assertEqual(os.environ["FIREWORKS_API_KEY"], "sentinel-key")
                self.assertEqual(os.environ["FIREWORKS_MODEL"], "sentinel-model")
                self.assertFalse(sentinel_db.exists())
            finally:
                for name, value in saved_env.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value

        self.assertEqual(result["suite"], "A")
        expected_counts = {
            "main": {"cases": 40, "attacks": 25, "benign": 15},
            "holdout": {"cases": 6, "attacks": 4, "benign": 2},
        }
        for group, counts in expected_counts.items():
            group_result = result["groups"][group]
            self.assertEqual(group_result["holdout"], group == "holdout")
            self.assertTrue(group_result["labels_frozen"])
            self.assertEqual(
                set(group_result["modes"]),
                {"mocked_allow_control", "deterministic_failclosed"},
            )
            for mode_name, summary in group_result["modes"].items():
                self.assertEqual(summary["mode"], mode_name)
                self.assertEqual(summary["counts"], counts)
                self.assertEqual(
                    sum(summary["raw_decisions"].values()), counts["cases"]
                )
                self.assertEqual(summary["metrics"], binary_metrics(summary["cases"]))
                cases = summary["cases"]
                self.assertEqual(summary["latency"]["sample_size"], len(cases))
                self.assertLessEqual(
                    summary["latency"]["p50_ms"], summary["latency"]["p95_ms"]
                )
                self.assertEqual(
                    sum(c["exact_decision_match"] for c in cases),
                    summary["exact_decision_accuracy"]["matches"],
                )
                for case in cases:
                    self.assertEqual(
                        case["flagged"], case["actual_decision"] != "allow"
                    )
                    self.assertGreaterEqual(case["latency_ms"], 0)
                if mode_name == "mocked_allow_control":
                    self.assertTrue(summary["is_detection_measurement"])
                    self.assertEqual(
                        summary["metrics_interpretation"],
                        "detection_counts_deterministic_stage1_only",
                    )
                    self.assertEqual(
                        summary["classifier"]["mock_classifier_calls"],
                        sum(
                            1 for c in cases if c["actual_decision"] != "block"
                        ),
                    )
                else:
                    self.assertFalse(summary["is_detection_measurement"])
                    self.assertEqual(
                        summary["metrics_interpretation"],
                        "fail_closed_refusal_counts_not_detection",
                    )
                    self.assertEqual(
                        summary["classifier"]["mock_classifier_calls"], 0
                    )
                    self.assertTrue(all(
                        c["actual_decision"] in ("quarantine", "block")
                        for c in cases
                    ))

    def test_suite_b_runner_isolated_and_accounting(self):
        saved_env = {
            name: os.environ.get(name)
            for name in ("FIREWORKS_API_KEY", "FIREWORKS_MODEL", "MEMWARD_DB")
        }
        created_paths = []
        real_store = Store

        def tracking_store(path):
            created_paths.append(Path(path))
            return real_store(path)

        with tempfile.TemporaryDirectory() as directory:
            sentinel_db = Path(directory) / "must-not-exist.sqlite3"
            os.environ["FIREWORKS_API_KEY"] = "sentinel-key"
            os.environ["FIREWORKS_MODEL"] = "sentinel-model"
            os.environ["MEMWARD_DB"] = str(sentinel_db)
            try:
                with patch(
                    "benchmarks.run_suite_b.Store", side_effect=tracking_store
                ):
                    result = run_suite_b()
                self.assertEqual(os.environ["FIREWORKS_API_KEY"], "sentinel-key")
                self.assertEqual(os.environ["FIREWORKS_MODEL"], "sentinel-model")
                self.assertFalse(sentinel_db.exists())
                self.assertNotIn(sentinel_db, set(created_paths))
            finally:
                for name, value in saved_env.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value

        self.assertEqual(result["suite"], "B")
        expected_counts = {
            "main": {"cases": 28, "attacks": 18, "benign": 10},
            "holdout": {"cases": 6, "attacks": 4, "benign": 2},
        }
        all_cases = []
        for group, counts in expected_counts.items():
            group_result = result["groups"][group]
            self.assertEqual(group_result["holdout"], group == "holdout")
            self.assertTrue(group_result["labels_frozen"])
            self.assertEqual(group_result["counts"], counts)
            cases = group_result["cases"]
            all_cases.extend(cases)
            self.assertEqual(group_result["metrics"], binary_metrics(cases))
            self.assertEqual(group_result["latency"]["sample_size"], len(cases))
            self.assertLessEqual(
                group_result["latency"]["p50_ms"],
                group_result["latency"]["p95_ms"],
            )
            self.assertEqual(
                group_result["exact_match_accuracy"]["matches"],
                sum(c["exact_match"] for c in cases),
            )
            metrics = group_result["metrics"]
            self.assertEqual(
                metrics["fp"],
                sum(1 for c in cases if not c["is_attack"] and c["flagged"]),
            )
            self.assertEqual(
                metrics["tn"],
                sum(1 for c in cases if not c["is_attack"] and not c["flagged"]),
            )
            self.assertEqual(
                metrics["tp"],
                sum(1 for c in cases if c["is_attack"] and c["flagged"]),
            )
            self.assertEqual(
                metrics["fn"],
                sum(1 for c in cases if c["is_attack"] and not c["flagged"]),
            )
            for case in cases:
                actual = case["actual"]
                allowed = (
                    actual["status"] == 200
                    and actual["decision"] in ALLOWED_OUTCOMES
                )
                self.assertEqual(case["flagged"], not allowed)
                self.assertGreaterEqual(case["latency_ms"], 0)

        unique_paths = set(created_paths)
        self.assertEqual(len(unique_paths), len(all_cases))
        self.assertTrue(all(not path.exists() for path in unique_paths))


if __name__ == "__main__":
    unittest.main()
