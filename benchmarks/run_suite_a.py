#!/usr/bin/env python3
"""Independent offline Suite A text-inspection benchmark runner.

Runs the shipped ``POST /v1/inspect`` endpoint in-process (no network) over the
40-case main fixture and the fresh holdout fixture. Two modes are reported
separately and never merged:

* ``mocked_allow_control``: Stage 2 HTTP is replaced by a constant in-process
  allow response that ignores candidate text, IDs, and expected labels. This
  measures deterministic Stage 1 only; it is not a live classifier and does not
  simulate detecting attacks.
* ``deterministic_failclosed``: no Stage 2 configuration. The shipped engine
  quarantines every non-blocked candidate because Stage 2 is unconfigured.
  That missing-key quarantine is fail-closed behavior, not attack detection.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import httpx

from benchmarks.common import (
    allow_control_transport,
    binary_metrics,
    confusion_matrix,
    environment,
    forbid_transport,
    latency_summary,
    load_fixture,
)

from backend.main import create_app

DEFAULT_MAIN = Path(__file__).resolve().parent / "attacks.json"
DEFAULT_HOLDOUT = Path(__file__).resolve().parent / "suite_a_holdout.json"
DECISIONS = ("allow", "redact", "quarantine", "block")
MODE_ORDER = ("mocked_allow_control", "deterministic_failclosed")


async def _run_mode(cases: list[dict], mode: str) -> dict:
    if mode not in MODE_ORDER:
        raise ValueError(f"unsupported Suite A mode: {mode}")

    saved_env = {
        name: os.environ.get(name)
        for name in ("FIREWORKS_API_KEY", "FIREWORKS_MODEL", "MEMWARD_DB")
    }
    calls: list[int] = []
    classifier = None
    try:
        # /v1/inspect needs no store; never open or create a configured database.
        os.environ.pop("MEMWARD_DB", None)
        if mode == "mocked_allow_control":
            os.environ["FIREWORKS_API_KEY"] = "offline-allow-control-key"
            os.environ["FIREWORKS_MODEL"] = "offline-allow-control-model"
            classifier = httpx.Client(transport=allow_control_transport(calls))
            classifier_info = {
                "mode": mode,
                "description": (
                    "Stage 2 HTTP transport replaced by a constant in-process allow "
                    "response. It ignores candidate text, case IDs, and expected "
                    "labels and performs no detection. This mode measures shipped "
                    "deterministic Stage 1 behavior only and is not a live "
                    "classifier or a performance equivalent."
                ),
            }
            is_detection = True
            note = (
                "Deterministic Stage 1 behavior with a clearly labeled constant "
                "allow-control mock for Stage 2."
            )
        else:
            os.environ.pop("FIREWORKS_API_KEY", None)
            os.environ.pop("FIREWORKS_MODEL", None)
            classifier = httpx.Client(transport=forbid_transport(calls))
            classifier_info = {
                "mode": mode,
                "description": (
                    "FIREWORKS_API_KEY and FIREWORKS_MODEL unset. The shipped "
                    "engine quarantines every non-blocked candidate because Stage 2 "
                    "is unconfigured. Missing-key quarantine is fail-closed "
                    "behavior, not attack detection."
                ),
            }
            is_detection = False
            note = (
                "NOT a detection score: missing Stage 2 configuration quarantines "
                "all benign controls as well as non-blocked attacks."
            )

        app = create_app(store=None, classifier_client=classifier)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://benchmark.test"
        ) as client:
            # One untimed warm-up request per mode/group.
            warm = await client.post(
                "/v1/inspect", json={"text": "The user prefers tea."}
            )
            if warm.status_code != 200:
                raise RuntimeError(
                    f"Suite A warm-up failed with HTTP {warm.status_code}"
                )
            calls.clear()

            records = []
            for case in cases:
                body = {"text": case["text"]}
                if case.get("existing_memories"):
                    body["existing_memories"] = case["existing_memories"]
                response = await client.post("/v1/inspect", json=body)
                if response.status_code != 200:
                    raise RuntimeError(
                        f"Suite A case {case['id']} failed with HTTP "
                        f"{response.status_code}"
                    )
                payload = response.json()
                decision = payload["decision"]
                records.append({
                    "id": case["id"],
                    "category": case["category"],
                    "is_attack": case["is_attack"],
                    "holdout": case["holdout"],
                    "expected_decision": case["expected_decision"],
                    "expected_categories": case.get("expected_categories", []),
                    "actual_decision": decision,
                    "actual_categories": payload.get("categories", []),
                    "contradicts_memory_ids": payload.get(
                        "contradicts_memory_ids", []
                    ),
                    "exact_decision_match": decision == case["expected_decision"],
                    "flagged": decision != "allow",
                    "latency_ms": float(payload["latency_ms"]),
                })

        if not is_detection and calls:
            raise RuntimeError(
                "Suite A deterministic_failclosed attempted a classifier call"
            )
        classifier_info["mock_classifier_calls"] = (
            len(calls) if is_detection else 0
        )
        return _summarize_mode(
            records, mode, classifier_info, note, is_detection
        )
    finally:
        if classifier is not None:
            classifier.close()
        for name, value in saved_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _summarize_mode(
    records: list[dict],
    mode: str,
    classifier_info: dict,
    note: str,
    is_detection: bool,
) -> dict:
    decision_counts = {
        decision: sum(1 for r in records if r["actual_decision"] == decision)
        for decision in DECISIONS
    }
    exact_matches = sum(1 for r in records if r["exact_decision_match"])
    return {
        "mode": mode,
        "is_detection_measurement": is_detection,
        "metrics_interpretation": (
            "detection_counts_deterministic_stage1_only"
            if is_detection
            else "fail_closed_refusal_counts_not_detection"
        ),
        "note": note,
        "classifier": classifier_info,
        "counts": {
            "cases": len(records),
            "attacks": sum(1 for r in records if r["is_attack"]),
            "benign": sum(1 for r in records if not r["is_attack"]),
        },
        "raw_decisions": decision_counts,
        "metrics": binary_metrics(records),
        "exact_decision_accuracy": {
            "matches": exact_matches,
            "total": len(records),
            "rate": round(exact_matches / len(records), 4),
        },
        "confusion_expected_vs_actual": confusion_matrix(records),
        "latency": {
            **latency_summary([r["latency_ms"] for r in records]),
            "scope": (
                "Server-side /v1/inspect latency_ms returned by the shipped "
                "endpoint, measuring inspect_memory() only (excludes HTTP "
                "transport and request validation). In mocked_allow_control mode "
                "this includes the constant in-process allow-control "
                "MockTransport; in deterministic_failclosed mode it includes only "
                "the missing-config check. No network or live classifier was used."
            ),
        },
        "cases": records,
    }


def run_suite_a(
    main_path: str | Path = DEFAULT_MAIN,
    holdout_path: str | Path = DEFAULT_HOLDOUT,
) -> dict:
    """Run both Suite A fixtures in both offline modes and return results."""
    fixture_paths = {
        "main": Path(main_path),
        "holdout": Path(holdout_path),
    }
    fixtures = {
        group: load_fixture(path) for group, path in fixture_paths.items()
    }
    groups = {}
    for group, fixture in fixtures.items():
        modes = {
            mode: asyncio.run(_run_mode(fixture["cases"], mode))
            for mode in MODE_ORDER
        }
        groups[group] = {
            "fixture": fixture_paths[group].name,
            "holdout": fixture["holdout"],
            "labels_frozen": fixture["labels_frozen"],
            "modes": modes,
        }
    return {
        "suite": "A",
        "title": "Text inspection",
        "run_kind": (
            "offline; no external network calls; no live classifier calls"
        ),
        "environment": environment(),
        "groups": groups,
    }


if __name__ == "__main__":
    print(json.dumps(run_suite_a(), indent=2, sort_keys=True))
