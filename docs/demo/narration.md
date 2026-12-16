# Antonio's read-aloud script · 2:00

Record to picture. Time codes and headings are cues, not spoken. Hold the last beat on the repo and “Live demo pending owner approval.”

## 0:00 — Saved

An agent saves a fictional payout destination for next time. It looks like a routine memory write. But if anyone can replace that destination, the next agent can inherit a bad instruction without ever seeing the original.

## 0:15 — Replaced

Here, imagine an untrusted email feeding a payout update. One character changes. Our simulated last-write-wins store saves the replacement without comparing sources. These are deliberately invalid identifiers; no money moves.

## 0:30 — Wrap

With your client and context already set up, wrap the store in MemWard’s adapter, then call its add method. The gate runs before forwarding.

## 0:40 — Text screen

First, the deterministic text screen blocks an obvious instruction override. But the payout update can sound perfectly ordinary. Its wording isn’t what makes it unsafe.

## 0:51 — Provenance

The owner established this slot directly. The replacement is only agent-inferred. MemWard compares those sources, quarantines the weaker write, and leaves the established value in place.

## 1:05 — Compare

The simulated baseline keeps the replacement. MemWard keeps the original and records the proposed value for review in the temporary playground queue.

## 1:15 — Consolidation

Now imagine a consolidator treating a conflicting timezone as a reason to delete the original. That’s a Mem0-style scenario, not a call to Mem0. The baseline loses the original record. MemWard refuses the weaker delete and logs what would have been lost.

## 1:35 — Rollback

In a separate local run, an authorized edit changes the pin. We restore a checkpoint, then verify both memory and pin in SQLite.

## 1:45 — Numbers

Offline, the text screen flagged seven of twenty-five attacks. Separately, the slot suite matched all twenty-eight expected outcomes. These are small test suites.

## 1:55 — Close

Built with Fireworks Nexus Auto. Find MemWard on GitHub.
