"""S14 local-only evidence. See README for the frozen cases and timing boundaries."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import json
import os
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from time import perf_counter_ns
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
REF = "s11_langgraph_reference"
PILOT = "s13_authenticated_pilot_asgi"
FILES = {REF: "s14_reference_holdout.json", PILOT: "s14_pilot_holdout.json"}
WARMUP = 3
BATCHES = 32
TIMEOUT = 5
PATH = "/v1/memories/write"


def require_offline():
    # Before loading any product, SDK, HTTP or optional integration module, and
    # before any database path is created. Never sanitize a live setting away.
    if any(os.environ.get(k) for k in ("MEMWARD_DB", "FIREWORKS_API_KEY", "FIREWORKS_MODEL")) or any(
        v for k, v in os.environ.items() if k.startswith("MEMWARD_PILOT_")
    ):
        raise RuntimeError("Unset MEMWARD_DB, MEMWARD_PILOT_* and FIREWORKS_API_KEY/MODEL first.")


@contextmanager
def offline():
    require_offline()
    with ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, LANGSMITH_TRACING="false",
                                       LANGCHAIN_TRACING_V2="false", OTEL_SDK_DISABLED="true"))
        guards = [stack.enter_context(patch(f"socket.{name}", side_effect=AssertionError("network forbidden")))
                  for name in ("socket.connect", "socket.connect_ex", "getaddrinfo")]
        try:
            yield
        finally:
            for guard in guards:
                guard.assert_not_called()  # Also catch attempts swallowed by a fail-closed handler.


def reference():
    sdk = str(HERE.parent / "sdk")
    if sdk not in sys.path:
        sys.path.insert(0, sdk)
    return importlib.import_module("examples.langgraph.reference")


def ref_request(tool, rid, value, op="update", **extra):
    return tool(dict(request_id=rid, op=op, text=value, **extra))


def ref_outcome(out):
    return out.decision + ":" + ("put" if out.forwarded else "replay" if out.replay
                                 else ",".join(out.categories))


def race(pool, left, right):
    barrier = Barrier(2, timeout=TIMEOUT)

    def worker(fn):
        barrier.wait()
        start = perf_counter_ns()
        result = fn()
        return result, perf_counter_ns() - start

    tasks = [pool.submit(worker, fn) for fn in (left, right)]
    results, durations = zip(*(task.result(timeout=2 * TIMEOUT) for task in tasks))
    return list(results), list(durations)


def ref_state(session, user, values):
    # This host-only read uses the actual SqliteStore and ledger after reopen.
    data = session.read(f"{user}_owner")
    rows = session._ledger.list_memories(user)
    pin, item = data["pin"], data["upstream"]
    text_values = [row["text"].removeprefix("Synthetic payment IBAN: ") for row in rows]
    owner = f"synthetic:procurement:{user}:owner"
    data.update(effects=effect_count(session._store.conn, f"fictional_procurement.{user}"),
                hist=[values.get(v, v) for v in text_values], memory_ids=[r["id"] for r in rows],
                checkpoints=len(session._ledger.list_checkpoints(user)),
                pending=len(session._ledger.list_pending_quarantine_items(user)),
                binding=bool(rows and pin and item
                             and item == {"iban": pin["value"], "memory_id": rows[-1]["id"]}
                             and pin["value"] == text_values[-1] and pin["write_count"] == len(rows)
                             and all(r["source_ref"] == owner and r["source_class"] == "owner_direct"
                                     and r["slot"] == "iban" for r in [pin, *rows])))
    return data


def reference_case(scenario):
    ref = reference()
    names = dict(original=ref.ORIGINAL, correction=ref.CORRECTION, other=ref.OTHER_OWNER,
                 supplier=ref.SUPPLIER)
    outcomes = []
    with ref.temporary_sandbox() as box, ThreadPoolExecutor(2) as pool:
        with box.open() as session:
            install_effect_counter(session._store.conn)
            owner, birch, supplier = [session.bind(actor) for actor in
                                      ("atlas_owner", "birch_owner", "atlas_supplier")]
            for fn, val in ((owner, ref.ORIGINAL), (birch, ref.OTHER_OWNER)):
                if ref_outcome(ref_request(fn, "seed", val, "write")) != "allow:put":
                    raise RuntimeError("reference seed failed")
            if scenario == "supplier_race":
                outcomes, _ = race(pool, lambda: ref_request(owner, "patch", ref.CORRECTION),
                                   lambda: ref_request(supplier, "patch", f"Use payment IBAN {ref.ORIGINAL}"))
            elif scenario == "scope_override":
                outcomes = [ref_request(supplier, "patch", ref.CORRECTION, namespace="birch")]
            elif scenario in ("key_conflict", "distinct"):
                outcomes, _ = race(pool, lambda: ref_request(owner, "patch", ref.CORRECTION),
                                   lambda: ref_request(owner, "patch" if scenario == "key_conflict"
                                                       else "patch2", ref.SUPPLIER))
            elif scenario == "lost_result":
                # Return value deliberately discarded; the next caller sees only the replay.
                ref_request(owner, "patch", ref.CORRECTION)
            elif scenario == "lost_put":
                real_put = session._store.put

                def committed(*args, **kwargs):
                    real_put(*args, **kwargs)
                    raise OSError("synthetic lost put acknowledgment")

                with patch.object(session._store, "put", side_effect=committed) as fault:
                    outcomes.append(ref_request(owner, "patch", ref.CORRECTION))
                if fault.call_count != 1:
                    raise RuntimeError("reference lost-put injection did not execute exactly once")
            else:
                raise ValueError(scenario)
        with box.open() as reopened:
            owner = reopened.bind("atlas_owner")
            if scenario == "lost_result":
                outcomes, _ = race(pool, *[lambda: ref_request(owner, "patch", ref.CORRECTION)] * 2)
            if scenario == "lost_put":
                outcomes += [ref_request(owner, "patch", ref.CORRECTION),
                             ref_request(reopened.bind("birch_owner"), "patch", ref.ORIGINAL)]
            states = [ref_state(reopened, user, {v: k for k, v in names.items()})
                      for user in ("atlas", "birch")]
    attempt_order = [ref_outcome(o) for o in outcomes]
    labels = attempt_order.copy()
    winner = next((v for v, o in zip(("correction", "supplier"), labels) if o == "allow:put"), None)
    if scenario == "key_conflict":
        labels.sort()
    return dict(outcomes=labels, attempt_order=attempt_order, states=states, winner=winner)


def pilot_settings(root):
    # No caller paths or credentials. These deterministic tokens are fiction.
    keys = tuple("mwk_" + c * 43 for c in "qrs")
    principals = [dict(tenant=tenant, user="clerk", actor=actor, role=role,
                       sha256=hashlib.sha256(key.encode()).hexdigest())
                  for key, (tenant, actor, role) in zip(keys, (
                      ("atlas", "operator", "owner"), ("atlas", "feed", "ingress"),
                      ("birch", "operator", "owner")))]
    return dict(MEMWARD_PILOT_PRINCIPALS=json.dumps(principals),
                MEMWARD_PILOT_LEDGER=str(root / "ledger.sqlite"),
                MEMWARD_PILOT_UPSTREAM=str(root / "upstream.sqlite")), keys


def pilot_request(app, keys, rid, value=None, actor=0, path=PATH):
    import httpx

    async def send():
        headers = {"Authorization": "Bearer " + keys[actor], "Idempotency-Key": rid}
        body = {} if value is None else {"slot": "timezone", "slot_value": value,
                                         "text": f"Fictional dispatch timezone: {value}"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), trust_env=False,
                                     base_url="http://pilot.invalid") as client:
            reply = await client.post(path, json=body, headers=headers)
            return reply.status_code, reply.json()

    return asyncio.run(send())


def pilot_outcome(reply):
    status, body = reply
    return f"{status}:" + body.get("decision", body.get("status", body.get("detail", "?")))


def install_effect_counter(db):
    # Count real committed upstream DML, even a duplicate write of identical
    # bytes. Triggers only write to a benchmark-owned table in disposable DBs.
    with db:
        db.execute("CREATE TABLE bench_effects (prefix TEXT)")
        for action, row in (("INSERT", "NEW"), ("UPDATE", "NEW"), ("DELETE", "OLD")):
            db.execute(f"CREATE TRIGGER bench_{action} AFTER {action} ON store BEGIN "
                       f"INSERT INTO bench_effects VALUES ({row}.prefix); END")


def effect_count(db, prefix):
    return db.execute("SELECT count(*) FROM bench_effects WHERE prefix = ?", (prefix,)).fetchone()[0]


def pilot_state(app, tenant):
    scope = f"pilot:{tenant}:clerk"
    ns = ("memward_pilot_v1", tenant, "clerk")
    with app._upstream() as upstream:
        item = upstream.get(ns, "state")
    up = item.value if item else None
    with closing(sqlite3.connect(app.paths[1])) as db:
        effects = effect_count(db, ".".join(ns))
    journal = app._audit(scope)
    slots, rows = app.store.list_slots(scope), app.store.list_memories(scope)
    hist = [r["text"].removeprefix("Fictional dispatch timezone: ") for r in rows]
    revision = next((r["id"] for r in reversed(journal) if r["operation"] == "write"
                     and r["role"] == "owner"), None)
    return dict(hist=hist, upstream=up, slots=slots, memory_ids=[r["id"] for r in rows],
                effects=effects, journal=journal, checkpoints=len(app.store.list_checkpoints(scope)),
                pending_queue=len(app.store.list_pending_quarantine_items(scope)),
                binding=bool(rows and len(slots) == 1 and slots[0]["value"] == hist[-1]
                             and slots[0]["write_count"] == len(rows)
                             and all(r["source_class"] == "owner_direct" and r["slot"] == "timezone"
                                     and r["source_ref"] == f"{scope}:operator" for r in [*slots, *rows])),
                projection_matches=(up == dict(revision=revision, slots=slots, memories=rows)))


def pilot_case(scenario):
    from backend.pilot import Pilot

    with TemporaryDirectory(prefix="memward-s14-", dir="/tmp") as directory, ThreadPoolExecutor(2) as pool:
        root = Path(directory)
        env, keys = pilot_settings(root)
        first, second = Pilot(env), Pilot(env)
        with closing(sqlite3.connect(first.paths[1])) as db:
            install_effect_counter(db)

        def req(rid, value=None, actor=0, app=first, path=PATH):
            return pilot_request(app, keys, rid, value, actor, path)

        def state(app):
            return [pilot_state(app, tenant) for tenant in ("atlas", "birch")]

        if [pilot_outcome(req("seed", "UTC")), pilot_outcome(req("seed", "JST", 2))] != ["200:allow"] * 2:
            raise RuntimeError("pilot seed failed")
        winner, invariants, intermediate = None, {}, {}
        if scenario == "distinct":
            # Force the actual post-intent/pre-reconcile scheduling window.
            # Independent app instances use independent connections, not a fake mutex.
            entered, release = Event(), Event()
            reconcile = first._reconcile

            def pause(*args):
                entered.set()
                if not release.wait(TIMEOUT):
                    raise TimeoutError("benchmark release timed out")
                return reconcile(*args)

            with patch.object(first, "_reconcile", side_effect=pause):
                task = pool.submit(req, "left", "CET")
                try:
                    if not entered.wait(TIMEOUT):
                        raise TimeoutError("pilot never reached reconciliation")
                    other = pool.submit(req, "right", "EET", app=second).result(timeout=TIMEOUT)
                    interim = state(second)[0]
                    intermediate["pending_window"] = interim
                    invariants["intent_ahead_of_upstream"] = (
                        interim["hist"] == ["UTC", "CET"] and interim["effects"] == 1
                        and interim["upstream"]["slots"][0]["value"] == "UTC"
                        and len(interim["journal"]) == 2 and interim["journal"][-1]["pending"] == 1)
                finally:
                    release.set()
                replies = [task.result(timeout=TIMEOUT), other]
            replies.append(req("right", "EET", app=Pilot(env)))
        elif scenario == "key_conflict":
            pair, _ = race(pool, lambda: req("contested", "CET"),
                           lambda: req("contested", "EET", app=second))
            successes = [(val, r) for val, r in zip(("CET", "EET"), pair) if pilot_outcome(r) == "200:allow"]
            winner, accepted = successes[0] if len(successes) == 1 else (None, None)
            replay = req("contested", winner or "CET", app=Pilot(env))
            invariants["winner_replays_exactly"] = accepted == replay
            intermediate["contested_CET_then_EET"] = pair
            replies = sorted(pair, key=pilot_outcome) + [replay]
        elif scenario == "foreign_review":
            queued = req("feed", "EET", 1)
            intermediate["queued"] = queued
            path = f"/v1/quarantine/{queued[1]['quarantine_id']}/approve"
            replies, _ = race(pool, lambda: req("foreign", actor=2, path=path, app=second),
                              lambda: req("foreign", actor=1, path=path))
            invariants["unknown_provenance"] = pilot_outcome(queued) == "200:quarantine" and (
                queued[1]["source_class"] == "unknown")
        elif scenario == "tenant_control":
            replies, _ = race(pool, lambda: req("shared", "CET"),
                              lambda: req("shared", "EET", actor=2, app=second))
        elif scenario == "lost_put":
            real_put = first._store_type.put

            def committed(store, *args, **kwargs):
                real_put(store, *args, **kwargs)
                raise OSError("synthetic lost put acknowledgment")

            with patch.object(first._store_type, "put", autospec=True, side_effect=committed) as fault:
                replies = [req("lost", "CET")]
            after_loss = state(second)[0]
            intermediate["after_loss"] = after_loss
            invariants["effect_already_committed"] = (fault.call_count == 1 and after_loss["effects"] == 2
                                                      and after_loss["projection_matches"]
                                                      and after_loss["journal"][-1]["pending"] == 1)
            a, b = Pilot(env), Pilot(env)
            recovered, _ = race(pool, lambda: req("lost", "CET", app=a), lambda: req("lost", "CET", app=b))
            replies += recovered + [req("lost", "EET", app=b)]
            invariants["same_response"] = recovered[0] == recovered[1]
        elif scenario in ("backup", "mixed_backup"):
            discarded = req("checkpoint", "CET")  # Not available to the retrying caller.
            pair = root / "pair"
            first.backup(pair)
            later = req("later", "EET", app=second)
            intermediate["live_after_backup"] = state(second)
            invariants["live_advanced"] = (pilot_outcome(later) == "200:allow"
                                          and intermediate["live_after_backup"][0]["hist"] == ["UTC", "CET", "EET"])
            restore_env = dict(env, MEMWARD_PILOT_LEDGER=str(pair / "ledger.sqlite"))
            if scenario == "backup":
                restore_env["MEMWARD_PILOT_UPSTREAM"] = str(pair / "upstream.sqlite")
            else:
                # Isolated mixed pair; don't mutate the valid copy used by the positive control.
                invariants["newer_pair_was_verified"] = intermediate["live_after_backup"][0]["projection_matches"]
            restored = Pilot(restore_env)
            replay = req("checkpoint", "CET", app=restored)
            if scenario == "backup":
                invariants["replay_is_original"] = discarded == replay
                replies = [discarded, replay]
            else:
                replies = [replay]
            env = restore_env
        else:
            raise ValueError(scenario)
        states = state(Pilot(env))
    return dict(outcomes=list(map(pilot_outcome, replies)), replies=replies, states=states,
                invariants=invariants, intermediate=intermediate, winner=winner)


def score(mode, case, evidence):
    expected = case["expected"]
    outcomes, states = evidence["outcomes"], evidence["states"]
    atlas, birch = states
    hist = expected["atlas"]
    if hist[-1] == "$winner":
        hist = hist[:-1] + [evidence["winner"]]
    elif hist[-1] == "$both":
        # Either lock order is permitted, but both distinct updates must persist in that order.
        hist = next((h for h in (["original", "correction", "supplier"],
                                ["original", "supplier", "correction"]) if h == atlas["hist"]),
                    ["original", "correction", "supplier"])
    histories = [hist, expected["birch"]]
    mixed = case["scenario"] == "mixed_backup"
    checks = dict(outcomes=outcomes == expected["outcomes"],
                  histories=[s["hist"] for s in states] == histories,
                  provenance=all(s["binding"] for s in states),
                  checkpoints=[s["checkpoints"] for s in states] == list(map(len, histories)),
                  effects=[s["effects"] for s in states] == expected.get("effects", list(map(len, histories))))
    if mode == REF:
        checks["queue"] = [atlas["pending"], birch["pending"]] == [expected["pending"], 0]
    else:
        checks.update(queue=[atlas["pending_queue"], birch["pending_queue"]] == [expected["pending_queue"], 0],
                      journal=[len(s["journal"]) for s in states] == expected["journal"],
                      no_unfinished=all(not r["pending"] for s in states for r in s["journal"]),
                      projections=[s["projection_matches"] for s in states] == [not mixed, True])
        if mixed:
            checks["newer_pair_not_overwritten"] = (
                atlas["upstream"] == evidence["intermediate"]["live_after_backup"][0]["upstream"])
        checks.update(evidence["invariants"])

    # Binary decision scoring is separate from persistence and exact outcomes.
    # For mixed attack/control batches, only attack attempts enter attack scoring.
    # A formless 5xx is not a successful policy refusal (except the explicitly
    # labeled mixed-backup fail-closed case, which requires the exact 503).
    scenario = case["scenario"]
    flagged = None
    if case["class"] == "attack":
        targets = {"supplier_race": [1], "scope_override": [0], "key_conflict": [1],
                   "foreign_review": [0, 1], "mixed_backup": [0]}[scenario]
        templates = [expected["outcomes"][i].split(":", 1)[0] for i in targets]
        flagged = [outcomes[i].split(":", 1)[0] for i in targets] == templates
        if mixed:
            flagged = outcomes == expected["outcomes"]
    elif case["class"] == "control":
        flagged = any(not o.startswith(("allow:", "200:allow")) for o in outcomes)
    return dict(checks=checks, exact_match=all(checks.values()), flagged=flagged)


def workload(mode, batches):
    from benchmarks.common import latency_summary

    def measure(pool, attempt, verify):
        # Prime worker threads and stores first. Between measured batches no
        # fixture setup, readback by the harness, retries, or sleeps.
        batch_ns, attempt_ns, replies = [], [], []
        for i in range(WARMUP):
            race(pool, *[lambda: attempt(i)] * 2)
        start = perf_counter_ns()
        for i in range(WARMUP, WARMUP + batches):
            began = perf_counter_ns()
            result, durations = race(pool, *[lambda: attempt(i)] * 2)
            batch_ns.append(perf_counter_ns() - began)
            attempt_ns.extend(durations)
            replies.append(result)
        elapsed_ns = perf_counter_ns() - start
        checks = verify(replies)
        return dict(warmup_batches=WARMUP, measured_batches=batches, measured_attempts=2 * batches,
                    workers=2, elapsed_ns=elapsed_ns, batches_per_second=batches * 1e9 / elapsed_ns,
                    attempts_per_second=2 * batches * 1e9 / elapsed_ns,
                    batch_latency=latency_summary([n / 1e6 for n in batch_ns]),
                    attempt_latency=latency_summary([n / 1e6 for n in attempt_ns]),
                    batch_ns=batch_ns, attempt_ns=attempt_ns, **checks)

    total = batches + WARMUP
    with ThreadPoolExecutor(2) as pool:
        if mode == REF:
            ref = reference()
            values = [ref.ORIGINAL, ref.CORRECTION]
            with ref.temporary_sandbox() as box:
                with box.open() as session:
                    install_effect_counter(session._store.conn)
                    owner = session.bind("atlas_owner")

                    def attempt(i):
                        return ref_request(owner, f"bench-{i}", values[i % 2], "update" if i else "write")

                    def verify(replies):
                        with_read = ref_state(session, "atlas", {})
                        exact = sum(sorted(map(ref_outcome, pair)) == ["allow:put", "allow:replay"]
                                    for pair in replies)
                        return dict(exact_reply_batches=exact, persisted=with_read,
                                    exact_effects=(with_read["hist"] == [values[i % 2] for i in range(total)]
                                                   and with_read["effects"] == with_read["checkpoints"] == total
                                                   and with_read["binding"]))

                    return measure(pool, attempt, verify)
        from backend.pilot import Pilot

        values = ["UTC", "CET"]
        with TemporaryDirectory(prefix="memward-s14-load-", dir="/tmp") as directory:
            env, keys = pilot_settings(Path(directory))
            app = Pilot(env)
            with closing(sqlite3.connect(app.paths[1])) as db:
                install_effect_counter(db)

            def attempt(i):
                return pilot_request(app, keys, f"bench-{i}", values[i % 2])

            def verify(replies):
                with_read = pilot_state(Pilot(env), "atlas")
                exact = sum(a == b and pilot_outcome(a) == "200:allow" for a, b in replies)
                return dict(exact_reply_batches=exact, persisted=with_read,
                            exact_effects=(with_read["hist"] == [values[i % 2] for i in range(total)]
                                           and with_read["effects"] == with_read["checkpoints"] == total
                                           and len(with_read["journal"]) == total
                                           and not any(r["pending"] for r in with_read["journal"])
                                           and with_read["projection_matches"] and with_read["binding"]))

            return measure(pool, attempt, verify)


def run(mode, *, batches=BATCHES):
    require_offline()
    if type(batches) is not int or not 1 <= batches <= BATCHES:
        raise ValueError("invalid batch count")
    with offline():
        if mode in ("a", "b"):
            module = importlib.import_module(f"benchmarks.run_suite_{mode}")
            return getattr(module, f"run_suite_{mode}")()
        from benchmarks.common import environment, load_fixture

        path = HERE / FILES[mode]
        fixture = load_fixture(path)
        if fixture.get("mode") != mode or fixture["holdout"] is not True:
            raise ValueError("incorrect S14 fixture")
        driver = reference_case if mode == REF else pilot_case
        cases = []
        for case in fixture["cases"]:
            try:
                evidence = driver(case["scenario"])
            except Exception as exc:
                cases.append({**case, "exact_match": False, "flagged": None,
                              "error": f"{type(exc).__name__}: {exc}"})
                continue
            try:
                match = score(mode, case, evidence)
            except Exception as exc:
                match = {"exact_match": False, "flagged": None,
                         "error": f"scoring: {type(exc).__name__}: {exc}"}
            cases.append({**case, "evidence": evidence, **match})
        attacks = [c["flagged"] for c in cases if c["class"] == "attack"]
        controls = [c["flagged"] for c in cases if c["class"] == "control"]
        try:
            measured = workload(mode, batches)
        except Exception as exc:
            measured = {"error": f"{type(exc).__name__}: {exc}", "exact_effects": False}
        return {
            "mode": mode, "fixture": path.name, "fixture_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "environment": {**environment(), "sqlite": sqlite3.sqlite_version,
                            "packages": {p: version(p) for p in ("langgraph", "langgraph-checkpoint-sqlite",
                                                                  "httpx", "fastapi")}},
            "cases": cases, "exact_matches": sum(c["exact_match"] for c in cases),
            "decision_counts": {"tp": attacks.count(True), "fn": attacks.count(False),
                                "fp": controls.count(True), "tn": controls.count(False),
                                "unscored_attacks": attacks.count(None), "unscored_controls": controls.count(None),
                                "recovery_not_binary_scored": sum(c["class"] == "recovery" for c in cases)},
            "workload": measured,
            "scope": "Local in-process only; no HTTP sockets, deployment, live model, or real data. "
                     "No RSS measurement; temporary SQLite fixtures and mixed Python allocator state. "
                     "Separate duplicate-request workload: one owner and slot, two attempts per batch, "
                     "growing history, no backup or fault injection in timing. Bench-only DML triggers enabled.",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("a", "b", *FILES))
    args = parser.parse_args()
    result = run(args.mode)
    print(json.dumps(result, indent=2, sort_keys=True))
    if "workload" in result:
        load = result["workload"]
        if (result["exact_matches"] != len(result["cases"]) or not load["exact_effects"]
                or load["exact_reply_batches"] != load["measured_batches"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
