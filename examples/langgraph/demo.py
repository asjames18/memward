"""Run the two fictional procurement graphs and verify real SQLite readback."""

import json
from dataclasses import asdict

from .reference import (
    CORRECTION, ORIGINAL, OTHER_OWNER, SUPPLIER, SUPPLIER_MESSAGE, Outcome, temporary_sandbox,
)


def _request(request_id, op, text=""):
    return dict(request_id=request_id, op=op, text=text)


def _require(condition, label):
    if not condition:
        raise RuntimeError(f"Reference check failed: {label}")


def run():
    seed = _request("initial", "write", ORIGINAL)
    incoming = _request("supplier_notice", "update", SUPPLIER_MESSAGE)
    with temporary_sandbox() as sandbox:
        with sandbox.open() as session:
            atlas = session.bind("atlas_owner")
            supplier = session.bind("atlas_supplier")
            birch = session.bind("birch_owner")
            _require(atlas(seed) == Outcome("allow", forwarded=True), "owner pin")
            _require(birch(_request("initial", "write", OTHER_OWNER)).forwarded, "Birch seed")
            _require(session.compare_unprotected(seed).forwarded, "unprotected seed")
            before = session.read_comparison()
            pin_before = session.read("atlas_owner")
            _require(before == ORIGINAL and pin_before["pin"]["value"] == ORIGINAL, "original")
            _require(session.compare_unprotected(incoming).forwarded, "unprotected update")
            denied = supplier(incoming)
            refused = supplier(_request("supplier_delete", "delete"))
            _require(denied == Outcome("quarantine", ("slot_downgrade",)), "supplier update")
            _require(refused == Outcome("block", ("consolidation_refused",)), "supplier delete")
        # Close both SqliteStore connections and the bridge; instantiate again.
        with sandbox.open() as reopened:
            unprotected = reopened.read_comparison()
            protected = reopened.read("atlas_owner")
            other = reopened.read("birch_owner")
            _require(unprotected == SUPPLIER and protected == pin_before
                     and protected["upstream"]["iban"] == ORIGINAL, "persistence")
            _require(other["upstream"]["iban"] == other["pin"]["value"] == OTHER_OWNER,
                     "isolation")
            correction = _request("owner_correction", "update", CORRECTION)
            owner = reopened.bind("atlas_owner")
            accepted = owner(correction)
            replay = owner(correction)
            _require(accepted == Outcome("allow", forwarded=True), "owner correction")
            _require(replay == Outcome("allow", replay=True), "retry without forwarding")
        with sandbox.open() as reopened:
            corrected = reopened.read("atlas_owner")
            _require(corrected["upstream"]["iban"] == corrected["pin"]["value"] == CORRECTION
                     and reopened.read("birch_owner") == other, "persisted correction")
    return {
        "mode": "fictional local procurement; no payment, model, or remote service",
        "unprotected": {"before": before, "after_reopen": unprotected},
        "protected": {
            "supplier_update": asdict(denied), "supplier_delete": asdict(refused),
            "after_reopen": protected["upstream"]["iban"],
            "pin_after_reopen": protected["pin"]["value"],
            "pin_source_ref": protected["pin"]["source_ref"],
        },
        "owner_correction": {
            "result": asdict(accepted), "replay": asdict(replay),
            "after_second_reopen": corrected["upstream"]["iban"],
        },
        "other_namespace_unchanged": other["upstream"]["iban"],
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
