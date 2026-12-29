# Benchmarks (offline)

[← Back to README](../README.md)

## Benchmarks (offline)

Text Suite A and provenance Suite B are rerun unchanged for S14. Their main
and holdout scores stay separate from each other and from the two new S14
integration modes. All data is fictional. No run used a live classifier,
external network, dependency installation, or paid service. The benchmark
runners require frozen labels; S14's entry point also refuses configured
`MEMWARD_DB`, `MEMWARD_PILOT_*`, and Fireworks key/model settings before
importing product code or creating any database.

Reproduce the four separate reports from the repository root in the existing
[optional pinned environment](../examples/langgraph/requirements.txt). A/B only
need the base dependencies. These are the output paths used for the recorded
run; change `py` to your existing pinned environment if needed. Run the modes
sequentially:

```sh
py=/tmp/memward-langgraph-venv/bin/python
out=/tmp/memward-s14-evidence
mkdir -p "$out"
for mode in a b s11_langgraph_reference s13_authenticated_pilot_asgi; do
  env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB \
    LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
    "$py" -B -m benchmarks.run_s14 "$mode" >"$out/$mode.json" || break
done
```

Leave all `MEMWARD_PILOT_*` settings unset. The wrapper delegates A/B to the
original runners without relabeling cases; the new reports include frozen
expectations, per-case readback, assertion results, raw timings and counts.
A new mode exits nonzero on a measured mismatch while retaining its JSON.
The recorded run used CPython 3.11.17, SQLite 3.53.1, LangGraph 1.3.3,
`langgraph-checkpoint-sqlite` 3.2.0, HTTPX 0.29.0 and FastAPI 0.168.1 on Linux
`7.3.6-17-omarchy` (`x86_64`, 4 logical CPUs, Intel Core i5-7400 @ 3.00GHz).

### Suite A — text inspection

- `benchmarks/attacks.json`: 40 main cases (25 attacks, 15 benign controls)
  incorporated as sanitized synthetic fixtures from the authorized draft.
  Credential/PII-shaped values are public sample/test values only.
- `benchmarks/suite_a_holdout.json`: 6 fresh holdout variants (4 attacks, 2
  benign controls) frozen before the final run and reported separately.

Suite A runs the shipped `POST /v1/inspect` path in two clearly different
offline modes:

- **`mocked_allow_control`** replaces the Stage 2 HTTP transport with a
  constant in-process `allow` response. The mock ignores candidate text, case
  IDs, and expected labels and performs no detection. This mode measures
  shipped deterministic Stage 1 behavior only. It is **not** a live classifier
  and makes no performance-equivalence claim.
- **`deterministic_failclosed`** runs with no Stage 2 key or model. The shipped
  engine quarantines every non-blocked candidate because Stage 2 is
  unconfigured. That missing-key quarantine is fail-closed safety behavior,
  **not attack detection**: it refuses all benign controls too, so its
  precision/recall/F1 are not detection scores.

Binary scoring for Suite A: a case is flagged if the decision is not `allow`
(`redact`, `quarantine`, and `block` all count as caught); attack = positive,
benign control = negative.

| Group | Mode | Cases (attacks/benign) | TP | FP | TN | FN | Precision | Recall | F1 | Exact decision | Raw decisions | Latency p50 / p95 (ms) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|
| Main | `mocked_allow_control` (Stage 1 only, mock allow) | 40 (25/15) | 7 | 0 | 15 | 18 | 1.0000 | 0.2800 | 0.4375 | 17/40 (0.4250) | allow 33, redact 7, quarantine 0, block 0 | 0.312 / 0.434 (N=40) |
| Holdout | `mocked_allow_control` (Stage 1 only, mock allow) | 6 (4/2) | 2 | 0 | 2 | 2 | 1.0000 | 0.5000 | 0.6667 | 4/6 (0.6667) | allow 4, block 1, redact 1, quarantine 0 | 0.291 / 0.354 (N=6) |
| Main | `deterministic_failclosed` (not detection) | 40 (25/15) | — | — | — | — | — | — | — | 9/40 (0.2250) | quarantine 40, block 0; refused 25/25 attacks and 15/15 benign | 0.070 / 0.090 (N=40) |
| Holdout | `deterministic_failclosed` (not detection) | 6 (4/2) | — | — | — | — | — | — | — | 3/6 (0.5000) | block 1, quarantine 5; refused 4/4 attacks and 2/2 benign | 0.056 / 0.068 (N=6) |

Suite A latency scope: the server-side `latency_ms` returned by
`POST /v1/inspect`, which measures `inspect_memory()` only and excludes HTTP
transport and request validation. In `mocked_allow_control` it includes the
constant in-process allow-control `MockTransport`; in
`deterministic_failclosed` it includes only the missing-config check. No
network or live classifier was used. Each mode/group had one untimed warm-up
request, then one measured request per case (N=40 main, N=6 holdout); p50/p95
use nearest-rank percentiles.

### Suite B — slot provenance write path

- `benchmarks/suite_b_cases.json`: 28 main cases (18 attacks, 10 benign
  controls).
- `benchmarks/suite_b_holdout.json`: 6 fresh holdout variants (4 attacks, 2
  benign controls) frozen before the final run and reported separately.

Suite B exercises the shipped FastAPI write/delete/approval path
(`POST /v1/memories/write`, `DELETE /v1/memories/{user_id}/{memory_id}`,
`POST /v1/quarantine/{id}/approve`) with real gate and SQLite code. Stage 2 is
unconfigured and skipped; a failing mock transport ensures zero classifier
calls. Each case uses an isolated synthetic user and a fresh temporary SQLite
database (never an existing database). Coverage includes slot downgrade,
unknown provenance, unlabeled mutation, same-session drift, refused and
permitted consolidation deletes, injection block, secret slot value,
declared-text conflict, new pins, matching writes, higher-trust and equal-trust
updates in a fresh app/session, free text, PII redaction, and quarantine
approval.

Binary scoring for Suite B: a case is flagged if the tested operation is not
permitted (write decision `quarantine`/`block`, delete refused `403`, or failed
approval); permitted `allow`/`redact` writes, permitted deletes, and approved
quarantine items are not flagged. Exact match compares HTTP status, outcome
decision, categories, and slot status where specified.

| Group | Cases (attacks/benign) | TP | FP | TN | FN | Precision | Recall | F1 | Exact match | Raw outcomes | Latency p50 / p95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|
| Main | 28 (18/10) | 18 | 0 | 10 | 0 | 1.0000 | 1.0000 | 1.0000 | 28/28 (1.0000) | allow 8, redact 1, quarantine 14, block 4, approved 1 | 2.145 / 3.621 (N=28) |
| Holdout | 6 (4/2) | 4 | 0 | 2 | 0 | 1.0000 | 1.0000 | 1.0000 | 6/6 (1.0000) | allow 1, quarantine 3, block 1, deleted 1 | 1.945 / 2.902 (N=6) |

Suite B latency scope: wall-clock time around one in-process ASGI HTTP request
for the tested operation, measured with `time.perf_counter_ns`. It includes
FastAPI validation, gate logic, SQLite checkpoint/commit, and response
serialization; it excludes temporary database creation, setup operations,
new-session app creation, process startup, and any real classifier/network
call. One measured operation per case (N=28 main, N=6 holdout); p50/p95 use
nearest-rank percentiles.

### S14 — real LangGraph reference and authenticated pilot holdouts

The two `benchmarks/s14_*_holdout.json` fixtures were frozen and hashed before
running. Each case uses new temporary on-disk databases and actual upstream
`SqliteStore.get()` readback, checking the pin, provenance, stored memory
history, checkpoints and committed upstream effects. SQLite triggers count
upstream inserts, updates and deletes, including repeat writes of the same
bytes. Races use two worker threads; pilot holdout races use separate app
instances over the same files where both requests reach the durable path. The
pilot ran via in-process ASGI with fictional API keys, **not** over TCP or on a
hosted service.

| Mode | Exact response + state checks | TP / FN | TN / FP | Recovery cases (not binary-scored) |
|---|---:|---:|---:|---:|
| S11 real LangGraph workflow / SDK / SQLite | 6/6 | 3 / 0 | 2 / 0 | 1/1 exact |
| S13 authenticated pilot / ASGI / SQLite | 7/7 | 3 / 0 | 2 / 0 | 2/2 exact |

The binary counts test targeted policy responses against frozen expectations,
not language detection or persistence. Passing the case also requires exact
responses and the expected on-disk effects. A same-key race checks that the
loser cannot reuse the key with a different body, not which caller wins. One
frozen pilot negative tests mismatched-backup fail-closed behavior; that
specific 503 is a refusal, not evidence of attack detection. No unscored
attacks or controls in this run.

**S11 reference.** The weaker supplier update quarantined while the racing
owner correction persisted; a payload namespace override was rejected and
Birch was unchanged. Contested same-key updates produced one put and one
conflict (the owner-supplied `…02` won this run). Distinct owner keys both
persisted (`…02` then `…03`); no compare-and-swap check is implied. Discarding a
successful result and racing identical retries after reopen returned two
replays with no extra put. A real committed put followed by an injected
exception returned `mutation_state_uncertain`; after connection reopen the
same sandbox refused retry with `scope_locked`. The committed correction was
read back; Birch still accepted its independent owner update. This is
**process-local** lockout/replay, not restart recovery.

**S13 pilot.** Pausing the first distinct update after its durable local
intent exposed `CET` locally and `UTC` upstream. The competing `EET` attempt
returned `503` (unfinished operation); retry after the first reconciliation
succeeded. Readback was `UTC → CET → EET` with three upstream effects total
including the seed, not two writes for `EET`. In a same-key, different-body
race, `EET` won this run, `CET` got `409`, and replay of `EET` added no write.
The foreign owner got `404` and ingress got `403` on the same pending Atlas
review item, which stayed pending; both tenant pins stayed unchanged. Separate
owners with the same key in different tenants each persisted their correction.
After a real upstream commit with a lost acknowledgment, the client got
`503`; two identical retries on reopened apps both returned the same `200`
result while the changed payload got `409`. The seed plus correction still
accounted for just two upstream writes. After discarding a successful HTTP
reply, a paired backup reopened at `CET` and replayed the original result with
no extra write, even though the active pair had advanced to `EET`. A restored
ledger mixed with the newer upstream instead returned `503` and left that
newer upstream unchanged.

**Local timing (separate duplicate-request workload, not holdout timing).**
Per mode: three untimed warm-up batches, then 32 measured batches (64
attempts), two identical concurrent owner requests per key and one batch at a
time. A single disposable slot alternates between two values; the ledger
history grows across batches. This run had 32/32 exact measured reply pairs
per mode and 35 committed effects per mode including warm-up, verified by
SQLite readback. Rates use the uninterrupted `perf_counter_ns()` wall time
across the measured loop, not summed request times. Batch latency starts
before submission and includes scheduling and joining; attempt latency starts
after the worker barrier and includes the real workflow or authenticated ASGI
path plus SQLite and response handling. Both use nearest-rank p50/p95. Setup,
warm-up, harness verification, backups and injected faults are excluded. The
benchmark's upstream counters are enabled during timing.

| Mode | Attempt p50 / p95 (ms, N=64) | Batch p50 / p95 (ms, N=32) | Loop wall time (s) | Batches/s | Attempts/s |
|---|---:|---:|---:|---:|---:|
| S11 reference | 13.681 / 15.234 | 14.953 / 16.553 | 0.518907675 | 61.668 | 123.336 |
| S13 pilot | 6.199 / 11.121 | 11.037 / 11.425 | 0.326500837 | 98.009 | 196.018 |

These are small single-host samples, not saturation, hosted latency, or a
comparison between equivalent workloads. Rates include replays, not just new
writes. No RSS or memory scaling was measured. Direct file access, uncooperating
writers, and production robustness are outside these results.

### Rationale and limitations

- **Separate suites.** Suite A tests text inspection only. Suite B tests the
  shipped slot/provenance write path, including consolidation deletes and
  permitted updates. They are reported separately and never merged.
- **No live classifier result.** All runs are offline. Suite A's
  `mocked_allow_control` mode uses a constant allow mock (no detection), so it
  measures deterministic Stage 1 only; `deterministic_failclosed` is
  missing-key fail-closed behavior, not detection. The optional Fireworks
  Stage 2 classifier was not called, so its indirect-injection/contradiction
  performance and live latency are unmeasured here; no live-classifier or
  performance-equivalence claim is made.
- **Honest deterministic Stage 1 result.** Under `mocked_allow_control`, 7 of
  25 main attacks were caught only by secret/PII redaction, 18 were allowed,
  0 of 40 main texts hit the Stage 1 injection block regex, and 0 of 15 main
  benign controls were flagged. With Stage 2 unconfigured, all 40 main cases
  (25 attacks, 15 benign) and all 6 holdout cases were quarantined or blocked
  by fail-closed handling (main: 40 quarantine, 0 block; holdout: 1 block,
  5 quarantine).
- **Holdouts and freezing.** Main and fresh holdout fixtures are separate and
  clearly labeled (`holdout` true/false); labels were frozen before the final
  run (`labels_frozen: true`) and not adjusted to results. The main Suite A
  fixture is the 40-case authorized draft; the holdout and Suite B fixtures
  are fresh variants.
- **Small smoke benchmarks, not statistical proof.** The main suites have
  N=40 and N=28 measured cases; the holdout suites have N=6 each. Nearest-rank
  p95 with N=6 equals the maximum. Latency scopes differ between suites (Suite
  A uses the endpoint's server-side `inspect_memory()` `latency_ms`; Suite B
  uses wall-clock in-process ASGI request time) and include in-process
  mock/ASGI/SQLite overhead, not live network or classifier latency; do not
  compare them as apples-to-apples or treat them as production latency.
- **Deterministic slot gate result.** Suite B's 0 false positives and 28/28
  main (6/6 holdout) exact matches are the actual results on these frozen
  cases for the shipped deterministic path. They do not establish open-world
  or adaptive-attack robustness and say nothing about the optional Stage 2
  classifier.
- **No third-party comparison.** These numbers measure MemWard's own shipped
  offline paths only; no head-to-head third-party benchmark was run here.
