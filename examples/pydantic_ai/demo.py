"""Offline Pydantic AI policy smoke using only a temporary MemWard Store."""

import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

import httpx
from pydantic_ai import Agent
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel
from pydantic_ai.usage import UsageLimits

from backend.main import create_app
from backend.store import Store

USER = "fictional-traveler"
SLOT = "timezone"
INITIAL = "Europe/Paris"
CORRECTION = "Europe/Rome"
PROPOSAL = "Asia/Tokyo"
LOW_TRUST = {"source_class": "agent_inferred", "source_ref": "synthetic:timezone:suggestion"}


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _no_classifier(_request):
    raise AssertionError("The offline fixture does not use a classifier.")


async def _call_tool(handler, **fixture_args):
    """The host registers exactly one tool for each deterministic Agent run."""
    name = handler.__name__

    async def script(messages, info):
        _require([tool.name for tool in info.function_tools] == [name], "Unexpected tool set.")
        if len(messages) == 1:
            return ModelResponse(parts=[ToolCallPart(name, fixture_args, tool_call_id=name)])
        return ModelResponse(parts=[TextPart("Fixture finished.")])

    agent = Agent(FunctionModel(script), tools=[handler], retries=0)
    run = await agent.run("Run the fictional timezone fixture.",
                          usage_limits=UsageLimits(request_limit=2, tool_calls_limit=1))
    returns = [part for message in run.new_messages() for part in message.parts
               if isinstance(part, ToolReturnPart)]
    _require(len(returns) == 1 and returns[0].tool_call_id == name, "Missing tool result.")
    # Report the handler's validated endpoint result, not the model's final text.
    return returns[0].content


async def _write(http, timezone, provenance):
    response = await http.post("/v1/memories/write", json={
        "user_id": USER, "text": f"Preferred timezone: {timezone}",
        "slot": SLOT, "slot_value": timezone, **provenance,
    })
    response.raise_for_status()
    return response.json()


async def _owner_write(http, timezone, source_ref):
    data = await _write(http, timezone, {"source_class": "owner_direct", "source_ref": source_ref})
    memory_id = data.get("memory_id")
    _require(data.get("decision") == "allow" and type(memory_id) is int and memory_id > 0,
             "Owner write was not confirmed; stopping fixture.")
    return {"decision": data["decision"], "memory_id": memory_id}


async def run():
    for setting in ("MEMWARD_DB", "FIREWORKS_API_KEY", "FIREWORKS_MODEL"):
        if os.environ.get(setting):
            raise RuntimeError(f"Unset {setting} for this offline fixture.")

    # The pinned framework can check for updates even with a local model.
    if os.environ.get("PYDANTIC_AI_NO_VERSION_CHECK") != "1":
        raise RuntimeError("Set PYDANTIC_AI_NO_VERSION_CHECK=1 for this offline fixture.")

    with (
        TemporaryDirectory(prefix="memward-pydantic-ai-", dir="/tmp") as directory,
        httpx.Client(transport=httpx.MockTransport(_no_classifier), trust_env=False) as classifier,
    ):
        path = Path(directory) / "memward.sqlite3"
        store = Store(path)

        def local_client():
            app = create_app(store=store, classifier_client=classifier)
            return httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://memward.invalid", trust_env=False)

        # Seed through the guarded API, then start a fresh gate session so the
        # seed's session-drift tracker does not carry over to the owner correction.
        async with local_client() as http:
            await _owner_write(http, INITIAL, "synthetic:timezone:owner-seed")
        before = store.get_slot(USER, SLOT)
        _require(before is not None and before["value"] == INITIAL, "Seed readback failed.")

        async with local_client() as http:
            async def update_timezone(timezone: Literal[CORRECTION]):
                """Apply the fictional owner's timezone correction."""
                return await _owner_write(http, timezone, "synthetic:timezone:owner-correction")

            owner = await _call_tool(update_timezone, timezone=CORRECTION)
            pin = store.get_slot(USER, SLOT)
            rows = store.list_memories(USER)
            corrected = store.get_memory(USER, owner["memory_id"])
            _require(pin is not None and pin["value"] == CORRECTION
                     and pin["source_class"] == "owner_direct"
                     and corrected is not None and corrected["text"] == f"Preferred timezone: {CORRECTION}"
                     and corrected["source_class"] == "owner_direct",
                     "Correction readback failed.")

            async def delete_timezone():
                """Request deletion of the corrected timezone as a low-trust suggestion."""
                response = await http.request("DELETE", f"/v1/memories/{USER}/{owner['memory_id']}",
                                              json=LOW_TRUST)
                data = response.json()
                _require(response.status_code == 403 and data.get("decision") == "block"
                         and data.get("categories") == ["consolidation_refused"],
                         "Expected a policy refusal; stopping fixture.")
                return {"status": "refused", "categories": data["categories"]}

            async def suggest_timezone(timezone: Literal[PROPOSAL]):
                """Propose a fictional timezone from a low-trust source."""
                data = await _write(http, timezone, LOW_TRUST)
                item_id = data.get("quarantine_id")
                _require(data.get("decision") == "quarantine" and data.get("memory_id") is None
                         and data.get("categories") == ["slot_downgrade"]
                         and type(item_id) is int and item_id > 0,
                         "Expected a policy quarantine; stopping fixture.")
                return {"decision": data["decision"], "categories": data["categories"],
                        "quarantine_id": item_id}

            def check_unchanged(reader):
                _require(reader.get_slot(USER, SLOT) == pin and reader.list_memories(USER) == rows,
                         "Protected state changed after a refused mutation.")

            deletion = await _call_tool(delete_timezone)
            check_unchanged(store)
            overwrite = await _call_tool(suggest_timezone, timezone=PROPOSAL)

        persisted = Store(path)
        check_unchanged(persisted)
        pending = persisted.list_pending_quarantine_items(USER)
        _require([item["id"] for item in pending] == [overwrite["quarantine_id"]],
                 "Quarantine readback failed.")
        events = persisted.list_audit_events(USER, include_mutations=True)
        return {
            "owner_update": owner,
            "low_trust_delete": deletion,
            "low_trust_overwrite": overwrite,
            "timezone_before": before["value"],
            "timezone_persisted": pin["value"],
            "pin_and_memories_unchanged_after_refusals": True,
            "audit": [{"id": event["id"], "decision": event["decision"],
                       "action": event.get("mutation", {}).get("action")}
                      for event in events],
        }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(run()), indent=2))
