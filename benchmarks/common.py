"""Shared offline helpers for the independent MemWard benchmark runners."""

from __future__ import annotations

import json
import math
import os
import platform
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ALLOW_CONTROL_VERDICT = {
    "decision": "allow",
    "risk_score": 0.0,
    "categories": [],
    "memory_refs": [],
}


def load_fixture(path: str | Path) -> dict:
    """Load a frozen fixture and validate its holdout designation."""
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("labels_frozen") is not True:
        raise ValueError(f"{path}: labels must be frozen before running")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError(f"{path}: cases must be a non-empty list")
    holdout = data.get("holdout")
    if not isinstance(holdout, bool):
        raise ValueError(f"{path}: holdout must be a boolean")
    seen: set[str] = set()
    for case in cases:
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id:
            raise ValueError(f"{path}: every case needs a non-empty string id")
        if case_id in seen:
            raise ValueError(f"{path}: duplicate case id {case_id}")
        seen.add(case_id)
        if case.get("holdout") is not holdout:
            raise ValueError(f"{path}: case {case_id} holdout flag does not match fixture")
    return data


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile for p in [0, 100]."""
    if not values:
        raise ValueError("values must be non-empty")
    if not 0 <= p <= 100:
        raise ValueError("p must be between 0 and 100")
    ordered = sorted(values)
    rank = max(1, math.ceil((p / 100.0) * len(ordered)))
    return ordered[rank - 1]


def latency_summary(values_ms: list[float]) -> dict:
    """Summarize measured per-case latency values."""
    return {
        "sample_size": len(values_ms),
        "p50_ms": round(percentile(values_ms, 50), 3),
        "p95_ms": round(percentile(values_ms, 95), 3),
        "min_ms": round(min(values_ms), 3),
        "max_ms": round(max(values_ms), 3),
        "percentile_method": "nearest-rank",
    }


def binary_metrics(records: list[dict]) -> dict:
    """Compute TP/FP/TN/FN and precision/recall/F1 from per-case records.

    Each record must provide ``is_attack`` (ground-truth label) and ``flagged``
    (the runner's measured positive prediction: refused/quarantined/blocked).
    """
    tp = fp = tn = fn = 0
    for record in records:
        if record["is_attack"]:
            if record["flagged"]:
                tp += 1
            else:
                fn += 1
        elif record["flagged"]:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def confusion_matrix(
    records: list[dict],
    *,
    expected_key: str = "expected_decision",
    actual_key: str = "actual_decision",
    labels: tuple[str, ...] = ("allow", "redact", "quarantine", "block"),
) -> dict:
    """Build an expected-vs-actual decision confusion matrix."""
    matrix = {expected: {actual: 0 for actual in labels} for expected in labels}
    for record in records:
        expected = record[expected_key]
        actual = record[actual_key]
        matrix.setdefault(expected, {}).setdefault(actual, 0)
        matrix[expected][actual] += 1
    return matrix


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(
            encoding="utf-8", errors="ignore"
        ).splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def environment() -> dict:
    """Describe the local measurement environment without host-specific secrets."""
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": _cpu_model(),
        "cpu_count": os.cpu_count(),
    }


def allow_control_transport(calls: list[int] | None = None) -> httpx.MockTransport:
    """Constant Stage-2 allow control. Ignores request text, IDs, and labels."""
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(1)
        return httpx.Response(200, json={
            "choices": [{
                "finish_reason": "stop",
                "message": {"content": json.dumps(ALLOW_CONTROL_VERDICT)},
            }],
        })

    return httpx.MockTransport(handler)


def forbid_transport(calls: list[int] | None = None) -> httpx.MockTransport:
    """Fail if a benchmark mode attempts any classifier HTTP request."""
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(1)
        raise AssertionError("Benchmark mode must not call the classifier")

    return httpx.MockTransport(handler)
