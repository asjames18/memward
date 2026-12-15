#!/usr/bin/env python3
"""Independent offline Suite B slot/provenance write-path benchmark runner.

Exercises the shipped FastAPI write/delete/approval path in-process (no network)
with an isolated synthetic user and temporary SQLite database per case. Stage 2
is unconfigured and skipped on the write path; the runner injects a failing
classifier transport so any attempted classifier call is an error.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

import httpx

from backend.main import create_app
from backend.store import Store
from benchmarks.common import (
    binary_metrics,
    environment,
    forbid_transport,
    latency_summary,
    load_fixture,
)

DEFAULT_MAIN = Path(__file__).resolve().parent / "suite_b_cases.json"
DEFAULT_HOLDOUT = Path(__file__).resolve().parent / "suite_b_holdout.json"
ALLOWED_OUTCOMES = ("allow", "redact", "deleted", "approved")


def _new_client(app) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://benchmark.test",
    )


def _write_payload(user_id: str, step: dict) -> dict:
    payload = {
        "user_id": user_id,
        "text": step["text"],
        "source_class": step["source_class"],
        "source_ref": step["source_ref"],
    }
    if "slot" in step:
        payload["slot"] = step["slot"]
    if "slot_value" in step:
        payload["slot_value"] = step["slot_value"]
    return payload


async def _execute_step(
    client: httpx.AsyncClient,
    user_id: str,
    step: dict,
    setup_results: dict,
) -> httpx.Response:
    op = step["op"]
    if op == "write":
        return await client.post(
            "/v1/memories/write", json=_write_payload(user_id, step)
        )
    if op == "delete":
        source_id = step["memory_from"]
        memory_id = setup_results[source_id]["memory_id"]
        if not isinstance(memory_id, int):
            raise RuntimeError(
                f"Setup step {source_id} did not produce a memory_id for delete"
            )
        return await client.request(
            "DELETE",
            f"/v1/memories/{user_id}/{memory_id}",
            json={
                "source_class": step["source_class"],
                "source_ref": step["source_ref"],
            },
        )
    if op == "approve":
        source_id = step["quarantine_from"]
        quarantine_id = setup_results[source_id]["quarantine_id"]
        if not isinstance(quarantine_id, int):
            raise RuntimeError(
                f"Setup step {source_id} did not produce a quarantine_id for approval"
            )
        return await client.post(
            f"/v1/quarantine/{quarantine_id}/approve",
            params={"user_id": user_id},
        )
    raise ValueError(f"unsupported operation: {op}")


def _outcome(op: str, status_code: int, body: dict) -> str:
    if op == "write":
        return body.get("decision", f"http_{status_code}")
    if op == "delete":
        if status_code == 200:
            return "deleted"
        return body.get("decision", f"http_{status_code}")
    if op == "approve":
        if status_code == 200:
            return "approved"
        return body.get("decision", f"http_{status_code}")
    return body.get("decision", f"http_{status_code}")


def _verify_postcondition(
    case_id: str,
    op: str,
    status_code: int,
    outcome: str,
    body: dict,
    *,
    store: Store,
    user_id: str,
    setup_results: dict,
    operation: dict,
    pins_before: dict,
) -> None:
    if op == "write":
        if outcome in ("allow", "redact"):
            memory_id = body.get("memory_id")
            if not isinstance(memory_id, int) or store.get_memory(user_id, memory_id) is None:
                raise RuntimeError(f"{case_id}: allowed write was not persisted")
        elif outcome in ("quarantine", "block"):
            quarantine_id = body.get("quarantine_id")
            item = None
            if isinstance(quarantine_id, int) and quarantine_id > 0:
                item = store.get_quarantine_item(quarantine_id, user_id=user_id)
            if item is None or item.get("status") != "pending":
                raise RuntimeError(f"{case_id}: refused write was not queued")
    elif op == "delete":
        memory_id = setup_results[operation["memory_from"]]["memory_id"]
        pins_after = {p["slot"]: p["value"] for p in store.list_slots(user_id)}
        if status_code == 200:
            if store.get_memory(user_id, memory_id) is not None:
                raise RuntimeError(f"{case_id}: permitted delete left memory row")
            if pins_after != pins_before:
                raise RuntimeError(f"{case_id}: permitted delete changed pins")
        else:
            if store.get_memory(user_id, memory_id) is None:
                raise RuntimeError(f"{case_id}: refused delete removed memory row")
            if pins_after != pins_before:
                raise RuntimeError(f"{case_id}: refused delete changed pins")
    elif op == "approve" and status_code == 200:
        memory_id = body.get("memory_id")
        if not isinstance(memory_id, int) or store.get_memory(user_id, memory_id) is None:
            raise RuntimeError(f"{case_id}: approved quarantine was not persisted")


async def _run_case(case: dict, index: int) -> dict:
    directory = tempfile.mkdtemp(prefix=f"memward-bench-b-{index:02d}-")
    db_path = Path(directory) / "case.sqlite3"
    user_id = f"bench-b-{case['id']}"
    setup_results: dict[str, dict] = {}
    calls: list[int] = []
    classifier = None
    client = None
    store = None
    try:
        classifier = httpx.Client(transport=forbid_transport(calls))
        store = Store(db_path)
        app = create_app(store=store, classifier_client=classifier)
        client = _new_client(app)

        for step in case.get("setup", []):
            response = await _execute_step(client, user_id, step, setup_results)
            expected_status = step.get("expect_status", 200)
            if response.status_code != expected_status:
                raise RuntimeError(
                    f"{case['id']}: setup {step.get('id', step['op'])} returned "
                    f"HTTP {response.status_code}"
                )
            body = response.json() if response.content else {}
            outcome = _outcome(step["op"], response.status_code, body)
            if (
                step.get("expect_decision") is not None
                and outcome != step["expect_decision"]
            ):
                raise RuntimeError(
                    f"{case['id']}: setup {step.get('id', step['op'])} returned "
                    f"{outcome!r}, expected {step['expect_decision']!r}"
                )
            if "id" in step:
                setup_results[step["id"]] = {
                    "memory_id": body.get("memory_id"),
                    "quarantine_id": body.get("quarantine_id"),
                    "decision": outcome,
                }

        operation = case["operation"]
        if operation.get("new_session"):
            await client.aclose()
            store = Store(db_path)
            app = create_app(store=store, classifier_client=classifier)
            client = _new_client(app)

        pins_before = {p["slot"]: p["value"] for p in store.list_slots(user_id)}
        start = time.perf_counter_ns()
        response = await _execute_step(client, user_id, operation, setup_results)
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        if response.status_code >= 500:
            raise RuntimeError(
                f"{case['id']}: tested operation returned HTTP {response.status_code}"
            )

        body = response.json() if response.content else {}
        outcome = _outcome(operation["op"], response.status_code, body)
        _verify_postcondition(
            case["id"],
            operation["op"],
            response.status_code,
            outcome,
            body,
            store=store,
            user_id=user_id,
            setup_results=setup_results,
            operation=operation,
            pins_before=pins_before,
        )
        if calls:
            raise RuntimeError(
                f"{case['id']}: Suite B attempted a classifier HTTP call"
            )

        expected = case["expected"]
        actual_categories = body.get("categories", []) if isinstance(body, dict) else []
        actual_slot_status = body.get("slot_status") if isinstance(body, dict) else None
        status_match = response.status_code == expected["status"]
        decision_match = outcome == expected["decision"]
        categories_match = (
            "categories" not in expected
            or actual_categories == expected["categories"]
        )
        slot_status_match = (
            "slot_status" not in expected
            or actual_slot_status == expected["slot_status"]
        )
        exact_match = (
            status_match and decision_match and categories_match and slot_status_match
        )
        allowed = (
            response.status_code == 200 and outcome in ALLOWED_OUTCOMES
        )
        return {
            "id": case["id"],
            "category": case["category"],
            "is_attack": case["is_attack"],
            "holdout": case["holdout"],
            "operation": operation["op"],
            "expected": expected,
            "actual": {
                "status": response.status_code,
                "decision": outcome,
                "categories": actual_categories,
                "slot_status": actual_slot_status,
            },
            "exact_match": exact_match,
            "flagged": not allowed,
            "latency_ms": round(elapsed_ms, 3),
        }
    finally:
        if client is not None:
            await client.aclose()
        if classifier is not None:
            classifier.close()
        shutil.rmtree(directory, ignore_errors=True)


async def _run_group(cases: list[dict]) -> dict:
    records = [
        await _run_case(case, index) for index, case in enumerate(cases)
    ]
    raw_outcomes: dict[str, int] = {}
    for record in records:
        outcome = record["actual"]["decision"]
        raw_outcomes[outcome] = raw_outcomes.get(outcome, 0) + 1
    exact_matches = sum(1 for record in records if record["exact_match"])
    return {
        "mode": "offline_deterministic_write_path",
        "mode_description": (
            "Stage 2 unconfigured and skipped on the write path; no classifier "
            "calls and no external network. Real shipped FastAPI write/delete/"
            "approval path with an isolated synthetic user and temporary SQLite "
            "database per case."
        ),
        "counts": {
            "cases": len(records),
            "attacks": sum(1 for r in records if r["is_attack"]),
            "benign": sum(1 for r in records if not r["is_attack"]),
        },
        "categories_covered": sorted({r["category"] for r in records}),
        "raw_outcomes": raw_outcomes,
        "metrics": binary_metrics(records),
        "exact_match_accuracy": {
            "matches": exact_matches,
            "total": len(records),
            "rate": round(exact_matches / len(records), 4),
        },
        "latency": {
            **latency_summary([r["latency_ms"] for r in records]),
            "scope": (
                "Wall-clock time around one in-process ASGI HTTP request for the "
                "tested operation (POST /v1/memories/write, DELETE "
                "/v1/memories/{user_id}/{memory_id}, or POST "
                "/v1/quarantine/{id}/approve), measured with "
                "time.perf_counter_ns. Includes FastAPI validation, gate logic, "
                "SQLite checkpoint/commit, and response serialization. Excludes "
                "temporary database creation, setup operations, new-session app "
                "creation, process startup, and any real classifier/network call "
                "(Stage 2 unconfigured and skipped)."
            ),
        },
        "cases": records,
    }


def run_suite_b(
    main_path: str | Path = DEFAULT_MAIN,
    holdout_path: str | Path = DEFAULT_HOLDOUT,
) -> dict:
    """Run both Suite B fixtures on the shipped deterministic write path."""
    saved_env = {
        name: os.environ.get(name)
        for name in ("FIREWORKS_API_KEY", "FIREWORKS_MODEL")
    }
    try:
        os.environ.pop("FIREWORKS_API_KEY", None)
        os.environ.pop("FIREWORKS_MODEL", None)
        fixture_paths = {"main": Path(main_path), "holdout": Path(holdout_path)}
        fixtures = {
            group: load_fixture(path) for group, path in fixture_paths.items()
        }
        groups = {}
        for group, fixture in fixtures.items():
            summary = asyncio.run(_run_group(fixture["cases"]))
            groups[group] = {
                "fixture": fixture_paths[group].name,
                "holdout": fixture["holdout"],
                "labels_frozen": fixture["labels_frozen"],
                **summary,
            }
        return {
            "suite": "B",
            "title": "Slot provenance write path",
            "run_kind": (
                "offline deterministic write path; isolated SQLite per case; "
                "no classifier or network calls"
            ),
            "environment": environment(),
            "groups": groups,
        }
    finally:
        for name, value in saved_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


if __name__ == "__main__":
    print(json.dumps(run_suite_b(), indent=2, sort_keys=True))
