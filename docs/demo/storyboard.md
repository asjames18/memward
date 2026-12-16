# MemWard · 2:00 demo storyboard

**Format:** 1280×720, silent with burned-in summary captions; see [narration](narration.md) for Antonio's voiceover. The dark cards are recreated diagrams, not browser footage. The status labels distinguish actual results, a simulated last-write-wins baseline, and reviewed README figures. No real users, payment activity, Mem0 invocation, classifier calls, or external assets.

| Time | Shot | Evidence shown |
|---|---|---|
| 0:00–0:15 | Introduce the saved payout slot. Open on the original fictional IBAN. | Isolated `/v1/playground/run` before-state. Persistence here means state in the simulation, not a real payment instruction. |
| 0:15–0:30 | Same slot, one character changes. Treat a poisoned email as the scenario setup, not a captured or processed email. | `stealth_iban_flip`: the response's simulated unprotected after-state replaces the original. Both identifiers are deliberately invalid. |
| 0:30–0:40 | Two lines around the existing add path. | Run `MemoryStoreAdapter(client, my_store)` then `guarded.add(text, **context)` with the installed SDK code and real in-process app. Owner write forwarded; weaker write not forwarded. Imports, client/store setup, and caller-supplied user/source/slot context are prerequisites, not part of the two-line wrap. |
| 0:40–0:51 | Layer 1: obvious instruction override. Do not display its text. | `obvious_injection`: `block` / `prompt_injection`. |
| 0:51–1:05 | Layer 2: compare source classes. | `stealth_iban_flip`: `owner_direct` pin vs. `agent_inferred` candidate; `quarantine` / `slot_downgrade`. Classifier unconfigured. |
| 1:05–1:15 | Recreated quarantine card: simulated replacement alongside retained owner pin. | Playground response verifies unchanged protected state and a matching pending quarantine entry in temporary SQLite. Literal IBAN comparison appears only in this isolated playground sequence. |
| 1:15–1:35 | A Mem0-style delete-on-contradiction attempt. Show what would be lost. | `mem0_delete`: simulated baseline removes its only timezone record; the real guard returns `block` / `consolidation_refused`, keeps the record and logs the refusal. No actual Mem0 call. |
| 1:35–1:45 | After an authorized edit, press the conceptual undo. | Separate trusted-local synthetic run: SDK owner edit changes the pin; `POST /v1/rollback/{snapshot_id}` returns HTTP 200 / `restored`; SQLite readback matches the original memories and pins. This is not available from the playground-only app and does not roll back external stores. |
| 1:45–1:55 | Side-by-side measurements with separate scope labels. | Exact [README benchmark tables](../../README.md#suite-a--text-inspection), not a new run: A main, deterministic Stage 1 with constant mock allow: 7/25 attacks flagged, 0/15 benign flagged, p50/p95 0.333/0.466 ms (inspect logic). B main, deterministic write path: 28/28 exact, 0/10 false positives, p50/p95 2.400/3.847 ms (in-process API + SQLite). README reports holdouts separately. These are small offline smoke suites, not evidence of generalization. |
| 1:55–2:00 | Nexus build credit, GitHub, live status. | Built with Fireworks Nexus Auto. `github.com/asjames18/memward` is the repository, not a live demo. **Live demo pending owner approval.** Respectful credit to OWASP Agent Memory Guard; no head-to-head claim. |

## Reproduce offline

From the repository root, use an existing Python environment with the project's dependencies, plus `rsvg-convert`, Noto Sans / Noto Sans Mono, FFmpeg with libx264, and ffprobe. The scripts do not start a server, use a configured database, or fetch anything. The capture rejects nonempty key/model/database settings, uses an in-process ASGI transport, creates fresh temporary SQLite state and exports only selected synthetic proof. Benchmark figures in the title cards are the reviewed README values.

```sh
# Set PYTHON to your existing project Python, if different from python.
PYTHON=${PYTHON:-python}
env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB PYTHONPATH=.:sdk \
  "$PYTHON" -B docs/demo/capture.py > /tmp/memward-demo-evidence.json
env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB PYTHONPATH=.:sdk \
  "$PYTHON" -B docs/demo/render.py /tmp/memward-demo-draft.mp4
ffprobe -v error -show_entries stream=codec_name,width,height,r_frame_rate,nb_frames:format=duration \
  -of json /tmp/memward-demo-draft.mp4
```

Before approving the final export, sample the code, IBAN comparison, consolidation, rollback, numbers and closing cards at normal size and on a small screen. If adding genuine app footage later, record only the fixed synthetic playground and label any trusted-local synthetic capture separately; do not expose a real workspace, database, shell history, key, session, or account details. Retain the distinguishing captions when adding narration.
