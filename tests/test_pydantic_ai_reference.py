"""Optional Pydantic AI smoke; never install anything during test discovery."""

import json
import os
import unittest
from importlib.metadata import version
from importlib.util import find_spec
from unittest.mock import patch

import httpx

HAS_PYDANTIC_AI = find_spec("pydantic_ai") is not None
if HAS_PYDANTIC_AI:
    from examples.pydantic_ai import demo


@unittest.skipUnless(HAS_PYDANTIC_AI, "optional Pydantic AI Slim: see examples/pydantic_ai/requirements.txt")
class PydanticAIReferenceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PYDANTIC_AI_NO_VERSION_CHECK="1", PYDANTIC_AI_NO_BANNER="1"))
        for name in ("MEMWARD_DB", "FIREWORKS_API_KEY", "FIREWORKS_MODEL"):
            os.environ.pop(name, None)
        for target in ("socket.socket.connect", "socket.socket.connect_ex", "socket.getaddrinfo"):
            blocked = self.enterContext(patch(target, side_effect=AssertionError("unexpected network")))
            self.addCleanup(blocked.assert_not_called)

    async def test_real_agent_tools_guarded_endpoints_and_persisted_state(self):
        self.assertEqual(version("pydantic-ai-slim"), "2.82.0")
        requests = []
        send = httpx.ASGITransport.handle_async_request

        async def record(transport, request):
            self.assertEqual(request.url.host, "memward.invalid")
            requests.append((request.method, request.url.path, json.loads(request.content)))
            return await send(transport, request)

        with patch.object(httpx.ASGITransport, "handle_async_request", record):
            result = await demo.run()

        owner = result["owner_update"]
        self.assertEqual(owner["decision"], "allow")
        self.assertEqual(result["low_trust_delete"], {
            "status": "refused", "categories": ["consolidation_refused"],
        })
        self.assertEqual(result["low_trust_overwrite"]["decision"], "quarantine")
        self.assertEqual(result["low_trust_overwrite"]["categories"], ["slot_downgrade"])
        self.assertEqual(result["timezone_before"], demo.INITIAL)
        self.assertEqual(result["timezone_persisted"], demo.CORRECTION)
        self.assertTrue(result["pin_and_memories_unchanged_after_refusals"])
        self.assertEqual([(e["decision"], e["action"]) for e in result["audit"]], [
            ("allow", None), ("allow", "overwrite"), ("block", "delete"), ("quarantine", "overwrite"),
        ])
        self.assertEqual([(method, path) for method, path, _ in requests], [
            ("POST", "/v1/memories/write"), ("POST", "/v1/memories/write"),
            ("DELETE", f"/v1/memories/{demo.USER}/{owner['memory_id']}"), ("POST", "/v1/memories/write"),
        ])
        _, correction, deletion, suggestion = [body for _, _, body in requests]
        self.assertEqual((correction["user_id"], correction["slot"], correction["source_class"]),
                         (demo.USER, demo.SLOT, "owner_direct"))
        self.assertEqual(deletion, {"source_class": "agent_inferred", "source_ref": "synthetic:timezone:suggestion"})
        self.assertEqual((suggestion["user_id"], suggestion["slot"], suggestion["slot_value"]),
                         (demo.USER, demo.SLOT, demo.PROPOSAL))
        self.assertEqual({key: suggestion[key] for key in deletion}, deletion)

    async def test_owner_failure_aborts_without_retry_or_other_mutation(self):
        send = httpx.ASGITransport.handle_async_request
        attempted = []

        async def fail_correction(transport, request):
            attempted.append(json.loads(request.content).get("slot_value"))
            if len(attempted) == 1:
                return await send(transport, request)
            return httpx.Response(503, json={"detail": "Fixture fault"})

        with patch.object(httpx.ASGITransport, "handle_async_request", fail_correction):
            with self.assertRaises(httpx.HTTPStatusError):
                await demo.run()
        self.assertEqual(attempted, [demo.INITIAL, demo.CORRECTION])

    async def test_refuses_config_and_requires_update_check_opt_out(self):
        for name in ("MEMWARD_DB", "FIREWORKS_API_KEY", "FIREWORKS_MODEL", "PYDANTIC_AI_NO_VERSION_CHECK"):
            with self.subTest(name=name), patch.dict(os.environ, {name: "not-for-this-fixture"}), \
                    patch.object(demo, "Store") as store:
                with self.assertRaisesRegex(RuntimeError, name):
                    await demo.run()
                store.assert_not_called()
