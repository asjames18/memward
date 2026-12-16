# Owner read-aloud script · live synthetic demo (pending owner approval)

**Status:** script only. Narration is **pending owner approval** and has not been recorded or impersonated. The captioned cut is silent; Antonio may record this in his own voice after the actual local recording run. Time cues are approximate chapter markers; captions are timed from the real recording.

## Intro

MemWard is a write-time provenance gate for agent memory. This is a live local synthetic run of the real software, with deliberately invalid fictional IBANs. No payment, model, or external network call happens here.

## Real LangGraph reference

This is the actual LangGraph reference graph, backed by on-disk SQLite stores in a fresh temporary sandbox. I enter a fictional supplier message that proposes a different IBAN, then run the unguarded graph. After reopening the store, the unprotected value has flipped from …01 to …02.

Now the same supplier message goes through the protected graph. MemWard quarantines the inferred update as a slot downgrade and forwards nothing. The supplier delete is blocked as a consolidation refusal. Reopening both stores shows the unprotected value still at …02, while the protected upstream and the owner pin remain …01. The Birch namespace is unchanged.

I run an owner correction, which is allowed and persisted as …03. Replaying the identical request returns replay true and forwarded false, so there is no duplicate upstream write. The full `examples.langgraph.demo` module also runs live in an offline subprocess and matches this step-by-step readback.

## Shipped isolated playground

Next is the shipped isolated playground UI with fixed synthetic presets. The stealth IBAN flip replaces …01 with …02 in the simulated last-write-wins baseline. The real gate returns quarantine and slot downgrade, leaving the memory and pin unchanged. The delete-on-contradiction preset drops the timezone in the simulation only; the real gate blocks it and retains the record. No Mem0 call is made.

## Trusted-local operator console

This is the shipped trusted-local operator console against a fresh temporary synthetic SQLite fixture. It loads the scoped audit events, quarantine inbox, and checkpoints. The inbox shows source classes and SHA-256 fingerprints, not raw values. The inferred supplier write stays pending while the owner pin is retained. A confirmation-bound rollback restores the scoped checkpoint, and the console reloads to show the restored state.

## Scope, limits, and Nexus Auto

This is a local synthetic demonstration. There is no live classifier, model, Mem0 call, payment, or external network request. The reference is a synchronous single-slot, trusted-host workflow, not authentication. SQLite is plaintext, and rollback restores MemWard state only, not an upstream store. The trusted-local console must not be exposed to the internet.

My favorite Nexus Auto feature is starting a fresh Auto session for each slice: it keeps implementation, offline tests, and independent review iterations clean and reproducible on the Fireworks auto route. Nexus Auto built the project; it is not the runtime classifier here.

The repository is github.com/asjames18/memward. The exact public commit, push, any hosting link, and final narration are pending owner approval. Antonio submits personally.
