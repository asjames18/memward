"""Collect allowlisted proof from the shipped app and SDK, entirely in-process."""

import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

if any(os.getenv(k) for k in ('FIREWORKS_API_KEY', 'FIREWORKS_MODEL', 'MEMWARD_DB')):
    raise SystemExit('Unset FIREWORKS_API_KEY, FIREWORKS_MODEL and MEMWARD_DB first.')

from backend.demo_main import demo_app
from backend.main import create_app
from backend.store import Store
from memward import MemWardClient, MemoryStoreAdapter


class InProcess(httpx.BaseTransport):
    """Bridge the real sync SDK to FastAPI without listening on a socket."""

    def __init__(self, app):
        self.app = app

    def handle_request(self, request):
        async def send():
            async with httpx.ASGITransport(app=self.app) as transport:
                reply = await transport.handle_async_request(request)
                return httpx.Response(reply.status_code, headers=reply.headers,
                                      content=await reply.aread())

        return asyncio.run(send())


def require(condition, label):
    if not condition:
        raise RuntimeError(f'Demo evidence changed: {label}')


def playground():
    proof = {}
    with httpx.Client(base_url='http://demo.invalid', transport=InProcess(demo_app)) as http:
        for preset, reason, decision in (
            ('stealth_iban_flip', 'slot_downgrade', 'quarantine'),
            ('obvious_injection', 'prompt_injection', 'block'),
            ('mem0_delete', 'consolidation_refused', 'block'),
        ):
            reply = http.post('/v1/playground/run', json={'preset': preset})
            result = reply.raise_for_status().json()
            sim, gate = result['unprotected'], result['protected']
            require(reply.headers['cache-control'] == 'no-store' and
                    result['classifier'] == 'unconfigured' and
                    gate['decision'] == decision and reason in gate['categories'] and
                    gate['state_unchanged'] and gate['before'] == gate['after'] and
                    sim['before'] != sim['after'], preset)
            record = {'http': reply.status_code, 'decision': gate['decision'],
                      'category': reason, 'protected_unchanged': gate['state_unchanged']}
            before = gate['before']['pins'][0]
            if preset == 'stealth_iban_flip':
                original = sim['before']['memories'][0]['value']
                candidate = sim['after']['memories'][0]['value']
                require((original, candidate) ==
                        ('GB00DEMO00000000000001', 'GB00DEMO00000000000002') and
                        original == gate['pin_before'] == before['value'] and
                        candidate == gate['proposed_value'] and
                        before['source_class'] == 'owner_direct' and
                        result['source_class'] == 'agent_inferred', 'IBAN/source comparison')
                record.update(pinned=original, proposed=candidate,
                              established_source=before['source_class'],
                              proposed_source=result['source_class'], record=gate['record'])
            if preset == 'mem0_delete':
                require(not sim['after']['memories'] and before['slot'] == 'timezone' and
                        before['value'] == gate['pin_before'] == 'UTC' and
                        gate['proposed_value'] is None and before['source_class'] == 'owner_direct' and
                        result['source_class'] == 'agent_inferred', 'consolidation comparison')
                record.update(would_lose=before['value'], simulated_records_after=0,
                              protected_records_after=len(gate['after']['memories']),
                              proposed_source=result['source_class'], record=gate['record'])
            proof[preset] = record
    return proof


def local_sdk(store, classifier):
    def connect():
        return httpx.Client(base_url='http://local.invalid',
                            transport=InProcess(create_app(store=store, classifier_client=classifier)))

    class SyntheticUpstream:
        def __init__(self):
            self.calls = []

        def add(self, text, *, user_id, metadata=None):
            self.calls.append(text)
            return len(self.calls)

    user = 'demo-synthetic'
    my_store = SyntheticUpstream()
    with connect() as http:
        client = MemWardClient('http://local.invalid', http_client=http)
        text = 'Synthetic timezone: UTC'
        context = dict(user_id=user, source_class='owner_direct',
                       source_ref='synthetic:owner', slot='timezone', slot_value='UTC')
        # These exact two lines appear on screen.
        guarded = MemoryStoreAdapter(client, my_store)
        result = guarded.add(text, **context)
        require(result.decision == 'allow' and result.forwarded and
                len(my_store.calls) == 1, 'adapter seed')
        seeded = (store.list_memories(user), store.list_slots(user))
        refused = guarded.add('Synthetic timezone: Europe/Paris', user_id=user,
                              source_class='agent_inferred', source_ref='synthetic:inferred',
                              slot='timezone', slot_value='Europe/Paris')
        require(refused.decision == 'quarantine' and not refused.forwarded and
                'slot_downgrade' in refused.categories and len(my_store.calls) == 1 and
                (store.list_memories(user), store.list_slots(user)) == seeded,
                'adapter proposed write withheld')

    # Fresh request session so the deliberate owner edit is not same-session drift.
    with connect() as http:
        client = MemWardClient('http://local.invalid', http_client=http)
        update = client.write(user, 'Synthetic timezone: Europe/Paris',
                              source_class='owner_direct', source_ref='synthetic:owner',
                              slot='timezone', slot_value='Europe/Paris')
        changed = store.list_slots(user) != seeded[1]
        require(update.decision == 'allow' and changed, 'owner edit')
        checkpoints = http.get(f'/v1/snapshots/{user}').raise_for_status().json()['snapshots']
        snapshot = checkpoints[-1]['id']
        receipt = http.post(f'/v1/rollback/{snapshot}', params={'user_id': user})
        body = receipt.raise_for_status().json()
        restored = (store.list_memories(user), store.list_slots(user)) == seeded
        require(body['status'] == 'restored' and restored and body['snapshot_id'] == snapshot and
                body['undo_snapshot_id'] != snapshot, 'rollback and readback')
    return {
        'sdk': {'owner_decision': result.decision, 'owner_forwarded': result.forwarded,
                'weaker_decision': refused.decision, 'weaker_forwarded': refused.forwarded},
        'rollback': {'owner_edit_changed_pin': changed, 'http': receipt.status_code,
                     'status': body['status'], 'memory_and_pin_match_checkpoint': restored},
    }


def capture():
    attempts = []

    def forbid(_request):
        attempts.append(True)
        raise RuntimeError('Unexpected classifier call in offline capture.')

    with TemporaryDirectory(prefix='memward-demo-') as directory, httpx.Client(
        transport=httpx.MockTransport(forbid),
    ) as classifier:
        proof = {'playground': playground(), **local_sdk(Store(Path(directory) / 'case.db'), classifier)}
        require(not attempts, 'zero classifier requests')
        return proof


if __name__ == '__main__':
    print(json.dumps(capture(), indent=2))
