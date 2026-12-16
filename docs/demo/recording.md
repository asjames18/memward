# S15 live synthetic demo recording harness

**Status:** harness implemented and tested in-process; **actual browser recording has NOT been executed in the current workspace sandbox**. The workspace sandbox reports `Loopback bind denied` (`PermissionError: [Errno 1] Operation not permitted`) and Chromium startup fails with `setsockopt: Operation not permitted (1)` in Crashpad followed by SIGTRAP. No sandbox permissions were weakened and no bypass was attempted. The parent may perform a separate narrow approved local runtime launch to record and attach supplemental evidence before review. Do not claim the video exists until that run succeeds.

This is a capture-only local demo harness, explicitly **not production UI**. It records actual browser viewport footage of real running software: no reconstructed cards of past output, no hardcoded verification, no external assets or telemetry, no personal profile, no desktop/window capture, and no credentials.

## What the recording shows

1. **Local capture harness (`docs/demo/harness`)** — clearly labeled `LOCAL DEMO HARNESS · NOT PRODUCTION UI`. Explicit fictional supplier-message and owner-correction inputs drive live buttons that call the actual `examples.langgraph.reference` graph in a fresh temporary SQLite sandbox:
   - seed owner pin, unprotected baseline, and Birch namespace;
   - unguarded supplier flip on the real unguarded LangGraph store;
   - protected supplier update (`quarantine` / `slot_downgrade`, `forwarded=false`);
   - protected supplier delete (`block` / `consolidation_refused`, `forwarded=false`);
   - reopen stores and read actual persisted values;
   - owner correction (`allow`, forwarded) and identical replay (`replay=true`, `forwarded=false`);
   - live subprocess execution of `examples.langgraph.demo` with its actual captured JSON.
2. **Shipped isolated playground UI** (`backend.demo_main:demo_app`, served unmodified on loopback): fixed presets `stealth_iban_flip` and `mem0_delete`. The unprotected baseline is labeled as a simulation; the protected verdicts and state checks are actual. No Mem0 invocation.
3. **Shipped trusted-local operator console** (`backend.main:app`, served on loopback with a fresh temporary synthetic SQLite fixture): scope `demo-atlas` is seeded through the real API routes with fictional invalid IBANs. The recording shows scoped counters, quarantine fingerprints/source classes, a confirmation-bound rollback to the latest checkpoint, and the reloaded rollback event. The harness independently verifies restored pin/memory SQLite readback after the servers stop.
4. **Harness scope & pending panel**: live scope, limits/non-claims, the Nexus Auto fresh-session feature example, and pending owner approvals. The repository is shown as `github.com/asjames18/memward` with exact public SHA/push/hosting/narration clearly marked pending.

Captions are burned in by FFmpeg using the recorder's actual chapter timestamps; the video is silent H.264 1280×720, capped at 120 seconds. Owner narration is a separate script (`narration_live.md`) and remains pending owner approval.

## Prerequisites (existing installed tools only)

- Existing pinned Python environment `/tmp/memward-langgraph-venv/bin/python` with the packages in `examples/langgraph/requirements.txt`.
- Existing installed Chromium at `/usr/bin/chromium` (override with `--chromium`).
- Existing Playwright module at `/usr/lib/node_modules/@playwright/cli/node_modules/playwright` (override with `--playwright`).
- Existing `node`, `ffmpeg`, `ffprobe` on `PATH`.
- A host/session where loopback `127.0.0.1` binding and Chromium startup are permitted.

No packages are installed or downloaded, no live model/classifier/Mem0 calls are made, and no paid services are used.

## Exact recording command

Run from the repository root outside the workspace sandbox with an approved narrow local runtime launch:

```sh
env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB -u MEMWARD_MODE \
  LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
  /tmp/memward-langgraph-venv/bin/python -B docs/demo/record.py
```

Optional flags: `--output`, `--evidence`, `--probe`, `--frames`, `--workdir`, `--chromium`, `--playwright`. All generated output paths must stay under `/tmp`; paths inside the repository are rejected.

## Outputs (all under `/tmp`, never committed)

- `/tmp/memward-s15-demo.mp4` — captioned H.264 1280×720 video, ≤120 s, video only.
- `/tmp/memward-s15-evidence.json` — actual captured loopback responses, DOM assertions, chapter timestamps, recorder/orchestrator checks, and console SQLite readback.
- `/tmp/memward-s15-probe.json` — raw/final `ffprobe` results, full FFmpeg decode result, frame timestamp summary, sample-frame paths, tool paths.
- `/tmp/memward-s15-frames/` — sample frames extracted at the actual chapter timestamps.
- `/tmp/memward-s15-*/` — raw Playwright WebM, server logs, temporary SQLite files, generated ASS captions.

## Isolation and safety

- Three servers bind only to `127.0.0.1` on ephemeral ports: the capture harness, the shipped isolated playground app, and the shipped trusted-local console app with a fresh temporary SQLite file.
- The harness refuses configured `FIREWORKS_API_KEY`, `FIREWORKS_MODEL`, `MEMWARD_DB`, `MEMWARD_MODE`, and any `MEMWARD_PILOT_*` before creating servers or databases. Provider/tracing environment variables are removed from child processes; tracing is forced off.
- Playwright uses a dedicated non-persistent headless Chromium context with `chromiumSandbox: true` (the script does not pass `--no-sandbox` and does not weaken the workspace sandbox), `serviceWorkers: "block"`, no storage state, no extensions, no personal profile, and no desktop capture. Video is native Playwright viewport-only recording at 1280×720.
- Every browser request is routed through a loopback-only allowlist; any non-loopback URL is aborted and fails the evidence check. Chromium is also launched with `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`, `--no-proxy-server`, and background networking disabled.
- All IBANs are deliberately invalid fictional fixtures. No payment, model, classifier, Mem0, external network, real user data, or existing database is used. `docs/demo/harness_server.py` runs the reference with sockets blocked in tests and a forbidden classifier transport.
- The trusted-local console is local-only and unauthenticated; it is never exposed publicly. The temporary console database and rollback verification are discarded with the `/tmp` run directory.

## Verification after a real run

The orchestrator fails closed unless:

- every live harness response is HTTP 200 and reports `verified: true` from actual reopened SQLite readback;
- the shipped playground returns actual protected `quarantine`/`slot_downgrade` and `block`/`consolidation_refused` results with simulated baselines clearly labeled;
- the shipped console loads scoped synthetic records, shows the rollback confirmation, returns HTTP 200 `restored`, reloads, and the temporary SQLite readback confirms the original pin/memory and pending quarantine item;
- `external_requests` is empty, there are no page/console errors, and all required chapters were captured;
- the final video probes as H.264 1280×720, duration ≤120 s, full FFmpeg decode exits 0, and frame timestamps are monotonic.

Inspect the sample frames at normal size before approving the cut, then attach the output paths and SHA-256 hashes to the review handoff. Keep the video and captures in `/tmp`; do not commit them.

## Pending owner gates

Actual recording run outside the sandbox; reviewer verdict on the exact S15 commit; exact public commit SHA and push/merge; tested public repository link; any public hosting/live URL and security review; video upload/visibility and tested URL; owner narration approval/recording; private redacted owner-only Nexus usage screenshot; official form fields/deadline; final submission by Antonio.
