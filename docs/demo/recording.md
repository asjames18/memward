# S15 live synthetic demo recording harness

**Status:** Chromium CDP recorder and system-FFmpeg assembly implemented and tested with synthetic frame events; real workflow tested in-process; **actual browser recording has NOT been executed in the current workspace sandbox**. The workspace sandbox reports `Loopback bind denied` (`PermissionError: [Errno 1] Operation not permitted`) and Chromium startup fails with `setsockopt: Operation not permitted (1)` in Crashpad followed by SIGTRAP. No sandbox permissions were weakened and no bypass was attempted. The parent may perform a separate narrow approved local runtime launch to record and attach supplemental evidence before review. Do not claim the video exists until that run succeeds.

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

Chromium CDP `Page.startScreencast` supplies actual 1280×720 viewport PNGs. Every delivered frame is acknowledged with `Page.screencastFrameAck`. Frame arrivals and chapter markers share one monotonic wall clock starting at the first viewport frame; the encoder holds the last viewport frame between compositor updates, and burns captions without stretching or rescaling time. Capture fails on timeout or overflow (120 seconds, 7,200 stored frames, 4 MiB per PNG, 512 MiB total). The final video is silent H.264 at 24 fps, no longer than 120 seconds. Owner narration is a separate script (`narration_live.md`) and remains pending owner approval.

## Prerequisites (existing installed tools only)

- Existing pinned Python environment `/tmp/memward-langgraph-venv/bin/python` with the packages in `examples/langgraph/requirements.txt`.
- Existing installed Chromium at `/usr/bin/chromium` (override with `--chromium`).
- Existing Playwright module for browser control and CDP at `/usr/lib/node_modules/@playwright/cli/node_modules/playwright` (override with `--playwright`).
- Existing `node`, system `ffmpeg` (with libx264 and ASS support), and `ffprobe` on `PATH`. No Playwright-bundled media executable is needed.
- A host/session where loopback `127.0.0.1` binding and Chromium startup are permitted.

No packages are installed or downloaded, no live model/classifier/Mem0 calls are made, and no paid services are used.

## Exact recording command

Run from the exact reviewed-code checkout root with the approved narrow local runtime launch. Use a fresh empty temporary HOME and an explicit PATH listing only the directories of the approved installed tools. Replace the example PATH as needed for the installed Node/Chromium/FFmpeg locations.

```sh
run=$(mktemp -d /tmp/memward-s15-parent.XXXXXX)
mkdir -m 700 "$run/home"
env -i HOME="$run/home" PATH=/path/to/installed/node/bin:/usr/bin:/bin \
  LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
  /tmp/memward-langgraph-venv/bin/python -B docs/demo/record.py \
  --workdir "$run/work" --output "$run/demo.mp4" \
  --evidence "$run/evidence.json" --probe "$run/probe.json" --frames "$run/samples"
```

Optional tool flags: `--chromium`, `--playwright`. All generated output paths must stay under `/tmp`, outside the repository; use distinct fresh paths and a nonexisting work directory (the recorder refuses reuse). Keep failed run directories separate from verified deliverables.

## Outputs (all under `/tmp`, never committed)

- `$run/demo.mp4` — captioned H.264 1280×720 video, ≤120 s, video only.
- `$run/evidence.json` — actual captured loopback responses, DOM assertions, chapter timestamps, recorder/orchestrator checks, and console SQLite readback.
- `$run/probe.json` — raw capture frame/byte/ACK counts and final `ffprobe` results, full FFmpeg decode result, frame timestamp summary, sample-frame paths, tool paths.
- `$run/samples/` — actual encoded sample frames extracted shortly after each chapter starts.
- `$run/work/` — original viewport PNGs and `video/frames.json` with monotonic timestamps, FFconcat timeline, server logs, temporary SQLite files, and generated ASS captions.

## Isolation and safety

- Three servers bind only to `127.0.0.1` on ephemeral ports: the capture harness, the shipped isolated playground app, and the shipped trusted-local console app with a fresh temporary SQLite file.
- The harness refuses configured `FIREWORKS_API_KEY`, `FIREWORKS_MODEL`, `MEMWARD_DB`, `MEMWARD_MODE`, and any `MEMWARD_PILOT_*` before creating servers or databases. Provider/tracing environment variables are removed from child processes; tracing is forced off.
- Playwright uses a dedicated non-persistent headless Chromium context with `chromiumSandbox: true` (the script does not pass `--no-sandbox` and does not weaken the workspace sandbox), `serviceWorkers: "block"`, no storage state, no extensions, no personal profile, and no desktop capture. CDP captures only page pixels; the browser-native confirmation dialog itself is outside the viewport capture. Its text, acceptance and actual restore response are checked separately, and the restored state appears in the recorded page.
- Every browser request is routed through a loopback-only allowlist; any non-loopback URL is aborted and fails the evidence check. Chromium is also launched with `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`, `--no-proxy-server`, and background networking disabled.
- All IBANs are deliberately invalid fictional fixtures. No payment, model, classifier, Mem0, external network, real user data, or existing database is used. `docs/demo/harness_server.py` runs the reference with sockets blocked in tests and a forbidden classifier transport.
- The trusted-local console is local-only and unauthenticated; it is never exposed publicly. The temporary console database and rollback verification are discarded with the `/tmp` run directory.

## Verification after a real run

The orchestrator fails closed unless:

- every live harness response is HTTP 200 and reports `verified: true` from actual reopened SQLite readback;
- the shipped playground returns actual protected `quarantine`/`slot_downgrade` and `block`/`consolidation_refused` results with simulated baselines clearly labeled;
- the shipped console loads scoped synthetic records, shows the rollback confirmation, returns HTTP 200 `restored`, reloads, and the temporary SQLite readback confirms the original pin/memory and pending quarantine item;
- `external_requests` is empty, there are no page/console errors, and all required chapters were captured;
- the final video probes as silent H.264 1280×720, duration ≤120 s, full FFmpeg decode exits cleanly, and decoded frame count and timestamp endpoints match the monotonic capture timeline to within one 24 fps frame.

Inspect the sample frames at normal size before approving the cut, then attach the output paths and SHA-256 hashes to the review handoff. Keep the video and captures in `/tmp`; do not commit them.

## Pending owner gates

Actual recording run outside the sandbox; reviewer verdict on the exact S15 commit; exact public commit SHA and push/merge; tested public repository link; any public hosting/live URL and security review; video upload/visibility and tested URL; owner narration approval/recording; private redacted owner-only Nexus usage screenshot; official form fields/deadline; final submission by Antonio.
