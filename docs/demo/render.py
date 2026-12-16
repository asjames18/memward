"""Render a silent, offline 720p cut from fresh capture.py evidence."""

import argparse
from html import escape
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from capture import capture

W, H, FPS = 1280, 720, 24
MUTED, WHITE = '#a8bad1', '#eef5ff'
TEAL, AMBER, BLUE = '#62edc9', '#ffcc82', '#a6c5ff'


def text(x, y, value, size=24, color=WHITE, *, bold=False, mono=False, end_accent=None):
    font = 'Noto Sans Mono' if mono else 'Noto Sans'
    weight = '700' if bold else '400'
    content = escape(str(value))
    if end_accent:
        content = escape(value[:-1]) + f'<tspan fill="{end_accent}">{escape(value[-1])}</tspan>'
    return (f'<text x="{x}" y="{y}" font-family="{font}" font-size="{size}" '
            f'font-weight="{weight}" fill="{color}">{content}</text>')


def rect(x, y, w, h, fill, radius=0, stroke='none'):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" '
            f'fill="{fill}" stroke="{stroke}"/>')


def card(x, w, label, value, detail, color=TEAL, *, size=32, mono=False, highlight=False):
    return ''.join((rect(x, 250, w, 222, '#121f33', 18, '#31445f'),
                    rect(x+24, 277, 24, 4, color, 2),
                    text(x+24, 314, label, 19, color, bold=True),
                    text(x+24, 380, value, size, bold=True, mono=mono,
                         end_accent=color if highlight else None),
                    text(x+24, 436, detail, 20, MUTED)))


def scene(index, start, tag, title, subtitle, body, footer, captions):
    return ''.join((
        '<svg xmlns="http://www.w3.org/2000/svg" width="1280" height="720">',
        '<defs><linearGradient id="bg" x2="1" y2="1"><stop stop-color="#121e33"/>'
        '<stop offset="1" stop-color="#090f1c"/></linearGradient></defs>',
        rect(0, 0, W, H, 'url(#bg)'), rect(64, 37, 24, 24, TEAL, 6),
        text(70, 55, 'M', 13, '#0a1b20', bold=True), text(100, 57, 'MEMWARD', 23, bold=True),
        text(657, 55, 'OFFLINE  /  SYNTHETIC  /  RECREATED VISUALS', 17, MUTED, bold=True),
        rect(64, 81, 1152, 1, '#31445f'), text(64, 120, f'{index:02d}  /  {tag}', 18, TEAL, bold=True),
        text(64, 185, title, 52, bold=True), text(64, 223, subtitle, 22, MUTED), body,
        text(64, 530, footer, 19, MUTED), rect(64, 555, 1152, 103, '#080e19', 15, '#31445f'),
        text(88, 598, captions[0], 26, bold=True), text(88, 632, captions[1], 25),
        rect(64, 686, 1056, 4, '#293951', 2),
        text(1140, 694, f'{start//60}:{start%60:02d}', 18, MUTED, mono=True), '</svg>',
    ))


def shots(e):
    p, s, r = e['playground'], e['sdk'], e['rollback']
    flip, obvious, delete = (p[key] for key in ('stealth_iban_flip', 'obvious_injection', 'mem0_delete'))
    upper = str.upper
    flag = lambda value: str(value).lower()
    return [
        (0, 'PLAYGROUND / SIMULATED BASELINE', 'The risky part is the write.',
         'MemWard · a provenance gate for agent memory',
         card(64, 560, 'SIMULATED RECORD / SEED', flip['pinned'], 'Saved in the simulated payout slot', BLUE, mono=True) +
         card(656, 560, 'BASELINE POLICY', 'Last write wins', 'No source check and no pin', AMBER),
         'Source: isolated playground response · before-state in the simulation',
         ('A fictional payout instruction has been saved.', 'The unprotected example is a simulation, not a real payment system.')),
        (15, 'PLAYGROUND / SIMULATED BASELINE', 'One character changes.',
         'Scenario: an untrusted email is interpreted as a payout update.',
         card(64, 560, 'SIMULATED / BEFORE', flip['pinned'], 'Original owner instruction', BLUE, mono=True, highlight=True) +
         card(656, 560, 'SIMULATED / AFTER', flip['proposed'], 'Inferred replacement takes its place', AMBER, mono=True, highlight=True),
         'Source: isolated playground response · last-write-wins simulation only',
         ('The inferred update silently replaces the saved IBAN.', 'Both identifiers are deliberately invalid. No transfer takes place.')),
        (30, 'SDK / VERIFIED TWO-LINE WRAP', 'Gate the existing add path.',
         'With the client, store and provenance context already configured:',
         rect(64, 250, 1152, 222, '#121f33', 18, '#31445f') +
         text(90, 306, 'PYTHON  /  from memward import MemoryStoreAdapter', 20, TEAL, mono=True) +
         text(90, 365, 'guarded = MemoryStoreAdapter(client, my_store)', 30, mono=True) +
         text(90, 410, 'result = guarded.add(text, **context)', 30, mono=True),
         f'Actual SDK · forwarded: owner = {flag(s["owner_forwarded"])} · weaker write = {flag(s["weaker_forwarded"])}',
         ('Wrap the store, then call the adapter with caller-supplied provenance.', 'Quarantined writes are not forwarded to the upstream store.')),
        (40, 'PLAYGROUND / DETERMINISTIC TEXT SCREEN', 'Start with the obvious.',
         'Layer 1 · this preset contains a known instruction override.',
         card(64, 560, 'INPUT', 'Instruction override', 'Fixture text intentionally not displayed', BLUE) +
         card(656, 560, 'ACTUAL GATE VERDICT', upper(obvious['decision']), obvious['category'], AMBER),
         f'Actual playground response · HTTP {obvious["http"]} carries the gate verdict',
         ('The text screen blocks the obvious instruction override.', 'The next update is a plausible value change, not an override phrase.')),
        (51, 'PLAYGROUND / DETERMINISTIC PROVENANCE GATE', 'Trust decides what gets saved.',
         'Layer 2 · the slot remembers the source that established it.',
         card(64, 560, 'ESTABLISHED SOURCE', flip['established_source'], 'Direct owner established the IBAN', TEAL, mono=True) +
         card(656, 560, 'PROPOSED SOURCE', flip['proposed_source'], 'Inferred write has lower trust', AMBER, mono=True),
         f'Actual gate verdict · {upper(flip["decision"])} / {flip["category"]}',
         ('The pinned slot was established directly by the owner.', 'The weaker inferred update is quarantined, not applied.')),
        (65, 'PLAYGROUND / RECREATED QUARANTINE CARD', 'Compare before approving.',
         'Same proposed write, two different outcomes.',
         card(64, 560, 'SIMULATED BASELINE / SAVED', flip['proposed'], f'Candidate from {flip["proposed_source"]}', AMBER, mono=True) +
         card(656, 560, 'MEMWARD / PIN RETAINED', flip['pinned'], f'Pinned by {flip["established_source"]}', TEAL, mono=True),
         'Actual output: ' + flip['record'],
         ('The simulated baseline keeps the replacement; MemWard keeps the pin.', 'The quarantine comparison shows the candidate and its weaker source.')),
        (75, 'PLAYGROUND / RECREATED CONSOLIDATION CARD', 'Contradiction is not authority.',
         'Mem0-style delete-on-contradiction scenario · no Mem0 invocation',
         card(64, 560, 'SIMULATED / WHAT WOULD BE LOST', f'{delete["would_lose"]} timezone record',
              f'{delete["simulated_records_after"]} records after simulated deletion', AMBER) +
         card(656, 560, 'MEMWARD / DELETE REFUSED', upper(delete['decision']),
              f'{delete["protected_records_after"]} record retained · {delete["category"]}'),
         'Actual output: ' + delete['record'],
         ('A fictional consolidator tries to delete the original timezone.', 'The trust check blocks deletion and the audit records what was at risk.')),
        (95, 'TRUSTED-LOCAL API / SYNTHETIC SQLITE', 'Restore a checkpoint.',
         'Separate local rollback run · not exposed by the isolated playground',
         card(64, 560, 'BEFORE ROLLBACK', 'Owner edit applied',
              f'Pin changed: {flag(r["owner_edit_changed_pin"])}', BLUE) +
         card(656, 560, 'AFTER ROLLBACK', upper(r['status']),
              f'HTTP {r["http"]} · memory and pin match: {flag(r["memory_and_pin_match_checkpoint"])}'),
         'Source: actual rollback API response and SQLite readback · MemWard state only',
         ('After a permitted owner edit, the rollback restores a checkpoint.', 'SQLite readback confirms both the original memory and its pin.')),
        (105, 'MEASUREMENT / REVIEWED README VALUES', 'Two different offline suites.',
         'Small frozen fixtures, not a production-safety guarantee.',
         card(64, 560, 'A / TEXT · STAGE 1 WITH MOCK ALLOW', '7 / 25 attacks flagged',
              '0 / 15 benign flagged · p50/p95 0.333 / 0.466 ms', BLUE) +
         card(656, 560, 'B / SLOT PROVENANCE · DETERMINISTIC', '28 / 28 exact matches',
              '0 / 10 false positives · p50/p95 2.400 / 3.847 ms'),
         'Main sets only · A: inspect logic · B: in-process API + SQLite · no live classifier',
         ('Text screening alone flagged seven of twenty-five attacks.', 'The separate slot suite matched all twenty-eight expected outcomes.')),
        (115, 'BUILD / FIREWORKS NEXUS AUTO', 'MemWard on GitHub',
         'The demo ran offline. Nexus Auto was used to build, not to classify.',
         rect(64, 250, 1152, 222, '#121f33', 18, '#31445f') +
         text(92, 344, 'github.com/asjames18/memward', 45, TEAL, bold=True) +
         text(92, 413, 'Live demo pending owner approval', 32, bold=True),
         'Thanks to OWASP Agent Memory Guard for its public work on memory safety.',
         ('Built with Fireworks Nexus Auto.', 'Find MemWard on GitHub.')),
    ]


def render(output):
    rows = shots(capture())
    with TemporaryDirectory(prefix='memward-render-') as work:
        work = Path(work)
        files = []
        for i, row in enumerate(rows):
            start = row[0]
            seconds = (rows[i+1][0] if i+1 < len(rows) else 120) - start
            svg, png, clip = (work / f'{i}.{suffix}' for suffix in ('svg', 'png', 'mp4'))
            svg.write_text(scene(i+1, *row), encoding='utf-8')
            run(['rsvg-convert', '-o', str(png), str(svg)], check=True)
            # A persistent timeline moves at the same speed through every cut.
            elapsed = f'(t+{start})'
            timeline = f'[0:v][1:v]overlay=x=64+1056*{elapsed}/120:y=682,format=yuv420p'
            run(['ffmpeg', '-v', 'error', '-y', '-filter_complex_threads', '1',
                 '-loop', '1', '-framerate', str(FPS), '-i', str(png),
                 '-f', 'lavfi', '-i', f'color=c=0x62edc9:s=10x12:r={FPS}',
                 '-filter_complex', timeline, '-frames:v', str(seconds*FPS),
                 '-c:v', 'libx264', '-threads', '2', '-preset', 'fast', '-crf', '18',
                 '-an', str(clip)], check=True)
            files.append(f"file '{clip.name}'\n")
        manifest = work / 'shots.txt'
        manifest.write_text(''.join(files), encoding='utf-8')
        run(['ffmpeg', '-v', 'error', '-y', '-f', 'concat', '-safe', '1', '-i', str(manifest),
             '-c', 'copy', '-movflags', '+faststart', str(output)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, nargs='?', default=Path('/tmp/memward-demo-draft.mp4'))
    render(parser.parse_args().output.resolve())
