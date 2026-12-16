# HackerSquad submission · S15 judge-ready draft (pending owner approvals)

- **Project:** MemWard
- **One-liner:** A write-time provenance gate that keeps agents from silently replacing trusted memory.
- **Repository:** `github.com/asjames18/memward` — local expansion branch `phase2/real-integration`; exact public commit SHA, tested repository link, and push are **pending owner approval**.
- **Live demo:** Pending owner approval; no public URL verified. Only loopback local runs are documented here.
- **Video:** S15 live synthetic recording harness and CDP/system-FFmpeg recorder prepared; actual browser recording is **pending an approved local runtime launch outside the workspace sandbox** and has not been uploaded. No video URL exists in this draft.
- **Official rules and submission guide (previously verified Dec 15, 2026 in `PHASE2-PROPOSAL.md`; re-check before submitting):**
  - Rules: https://ultra-fast-buildathon.fireworks.ai/rules — real run, explain limits, private redacted Nexus usage proof, public repo, one submission; token spend does not count as judging points.
  - Submission guide: https://ultra-fast-buildathon.fireworks.ai/what-to-submit — on-screen real input/result and a specific favorite Nexus feature example.

## Project description

MemWard pins each fact slot to the source that established it and quarantines writes that cannot prove trusted provenance. The S15 live demonstration uses a fictional procurement assistant with deliberately invalid IBANs:

- A real LangGraph `StateGraph` workflow and on-disk LangGraph SQLite stores run in a fresh temporary sandbox. The unguarded graph flips the supplier IBAN on disk; the protected graph routes the same proposal through the real MemWard SDK and FastAPI gate in-process, quarantines the weaker supplier update as `slot_downgrade`, and blocks the supplier delete as `consolidation_refused`. Reopened SQLite stores confirm the protected value and owner pin are unchanged. An explicit owner correction is allowed and persisted, and an identical replay returns `replay=true` with `forwarded=false`.
- The shipped isolated playground UI runs fixed synthetic presets. Its unprotected baseline is clearly labeled as a last-write-wins simulation; the protected path uses the real deterministic gate and SQLite readback. The Mem0-style delete preset does not invoke Mem0.
- The shipped trusted-local operator console loads a fresh temporary synthetic SQLite fixture through the real API, displays scoped counters, quarantine fingerprints/source classes, and performs a confirmation-bound rollback whose restored memory and pin are independently verified by SQLite readback.
- A capture-only local harness page in `docs/demo/harness` drives the live LangGraph steps with explicit input and buttons. It is labeled **local demo harness, not production UI**, and is not part of the shipped product.

All data is fictional; IBANs are deliberately invalid; no payment, live classifier, model, Mem0, external network request, or real user data is involved.

## Nexus Auto feature example

**My favorite Nexus Auto feature is starting a fresh Auto session for each slice:** it keeps implementation, offline tests, and independent review iterations clean and reproducible on the Fireworks `auto` route. The project was built directly in fresh Fireworks Nexus Auto sessions (`nexus codex status`: Connection on, Provider Fireworks, Model auto); Nexus Auto built the project and is not used as the runtime classifier in this demo. This is the owner-voice script theme for narration; final narration requires owner approval and has not been recorded by the builder.

## Evidence scope and limitations

- **Live in the local recording:** real LangGraph reference graph + reopened SQLite readback; real MemWard SDK → FastAPI gate in-process; shipped isolated playground UI; shipped trusted-local console with a fresh temporary synthetic SQLite fixture.
- **Simulated and labeled:** the playground's unprotected last-write-wins baseline; the Mem0-style delete preset (no Mem0 call); the unguarded comparison store in the LangGraph reference (a separate database, host-only control).
- **Not exercised / no claim:** no live Fireworks classifier request, no live model call, no real Mem0 integration, no real financial data or payment, no production authentication, no compliance certification, no hosted capacity or production-readiness claim.
- **Known limits:** the reference is a synchronous single-slot workflow with trusted-host route binding, not authentication; SQLite files are plaintext; replay cache and lockout are process-local; cross-store writes are not atomic; rollback restores MemWard memories and pins only, not an upstream store; the trusted-local console must not be exposed to the internet.
- **Offline benchmarks:** small frozen suites are reported separately in the README (Suite A text inspection, Suite B slot provenance, S14 LangGraph/pilot holdouts). They are offline smoke/evidence suites, not a live-classifier or third-party comparison. No new benchmark numbers are claimed in this submission draft.
- **Official rules:** use only the two official URLs above; confirm current form fields, deadline/time zone, category/track, and any attestations on the official site before submission.

## Offline verification on this revision

Run both existing environments with provider/database settings unset:

```sh
env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB \
  LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
  /tmp/memward-day1-venv/bin/python -B -m unittest discover -s tests -v

env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB \
  LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
  /tmp/memward-langgraph-venv/bin/python -B -m unittest discover -s tests -v
```

The builder handoff records exact counts and results for the reviewed commit. The recording harness additionally verifies live responses, SQLite readback, FFmpeg decode, and `ffprobe` metadata when run outside the workspace sandbox.

## Owner-only private checklist (not captured here; no secrets)

- [ ] **Redacted Nexus usage proof:** capture only from Antonio's own Nexus account/dashboard, outside this repository and outside the demo browser/harness. Show only what the official rules require (for example models/use/savings). Redact API keys/tokens, account email/name/user ID, billing/payment details, organization/workspace identifiers, IP addresses, URLs containing tokens, browser tabs/history/bookmarks, desktop notifications/other apps, and any private project data. Check crops and image metadata, store privately outside git, and attach only in the final submission if required.
- [ ] **No false evidence:** the harness never captures account dashboards, logs, credentials, existing databases, or live account data. Do not put the usage screenshot or any key in the public repository or demo video.

## Pending owner approvals and final submission checklist

- [ ] Reviewer verdict on the exact S15 local commit on `phase2/real-integration`.
- [ ] Approve and perform the actual local recording run outside the workspace sandbox (`docs/demo/recording.md`), inspect sample frames/timing, and attach output paths/SHA-256 hashes. No recording has been completed yet.
- [ ] Approve exact public commit SHA and push/merge; verify the public repository link at that exact SHA. Local `main` remains `4212f773e7dbad39f9e663093c9b8e0b57e2d850`.
- [ ] Approve any hosting/live demo URL and security review. If hosted, expose only the isolated fixed-preset playground app, never the trusted-local console or configured databases; otherwise keep "Live demo pending owner approval."
- [ ] Approve narration (owner voiceover from `docs/demo/narration_live.md`, or silent captioned cut). The builder does not impersonate Antonio.
- [ ] Choose video upload channel/visibility, upload the final cut, and verify a judge-accessible URL.
- [ ] Confirm official HackerSquad form fields, category/track, deadline/time zone, disclosures, and attestations; Antonio reviews and submits personally.
