# HackerSquad submission · draft for owner review

- **Project:** MemWard
- **One-liner:** A write-time provenance gate that keeps agents from silently replacing trusted memory.
- **Repository:** `github.com/asjames18/memward`
- **Live demo:** Pending owner approval; no live URL verified.
- **Video:** Two-minute offline captioned draft; final recording/upload pending owner approval.

## Project description

An agent can read an untrusted message once and remember a bad instruction long after the message is gone. MemWard records which source established each protected fact slot and holds weaker replacements for review instead of silently overwriting that slot. It also refuses lower-trust consolidation deletes and can restore its own memory and pins from a checkpoint.

The demo uses fixed fictional playground presets, a simulated unprotected baseline, and real offline gate/SQLite results. The Python SDK wraps an existing store's add path; a separate trusted-local capture verifies rollback. No payment, live classifier, real Mem0 call, or real user data is involved. Built with Fireworks Nexus Auto. Thanks to the OWASP Agent Memory Guard team for its public work on memory safety; we did not run a comparison.

**Evidence:** The reviewed README reports two separate small offline suites. Suite A's Stage 1-only mock-allow control flagged 7/25 attacks and 0/15 benign inputs (p50/p95 0.333/0.466 ms for inspect logic). Suite B matched 28/28 expected outcomes, with 0/10 false positives (p50/p95 2.400/3.847 ms for in-process requests including SQLite). Holdouts are reported separately in the README. These results do not measure live classifier quality or real-world protection.

**Limits:** The trusted-local API trusts caller-supplied user scope and source labels; it is not production authentication. Local SQLite is plaintext. The isolated playground serves fixed synthetic presets only, not trusted-local routes. The optional classifier was not called; the thin Mem0-compatible shim is not a full integration. Rollback restores MemWard state, not an external store.

## Owner-only checklist

- [ ] Obtain review approval for the exact local revision and approve the public copy and cut. If desired, record narration from the script, then verify the final captioned export, identifiers, timing and audio; the current draft is silent.
- [ ] Confirm the official HackerSquad form, entry rules, deadline/time zone, team/entrant fields, category/track, and any required disclosures, permissions or attestations. These are not verified here. Add any required asset or contact details in the form, not in this repo.
- [ ] Verify the public repository revision/version judges should see. This prep does not push local work; any push needs separate owner approval.
- [ ] Choose an approved hosting/upload channel and visibility; upload the final video and verify its judge-accessible URL. No video URL exists in this draft.
- [ ] Confirm whether a live demo is required. If needed, separately approve deployment, exposure and security review of the fixed synthetic-only app, then verify the approved live URL and that trusted-local routes are not exposed. Until then use “Live demo pending owner approval,” not a placeholder URL.
- [ ] Antonio reviews the final fields and submits. No upload, deployment, publication or submission is performed by this prep.
