"""Pure caption, timestamp, and evidence helpers for the S15 demo recording.

This module has no product-runtime side effects. It never fabricates capture
results: captions are timed from the recorder's actual chapter timestamps, and
``verify_evidence`` validates the captured loopback responses before media
assembly.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

MAX_DURATION = 120.0
WATERMARK = "LOCAL DEMO HARNESS · REAL RUNNING CODE · SYNTHETIC DATA · LOOPBACK ONLY"

# Captions are keyed by the chapter IDs recorded by docs/demo/record_demo.cjs.
# They are burned in by FFmpeg only after the real recording supplies timestamps.
CAPTIONS = {
    "intro": (
        "MemWard — a write-time provenance gate for agent memory.\n"
        "Local synthetic demo: real running code, invalid fictional IBANs, no payments."
    ),
    "langgraph_seed": (
        "Real LangGraph StateGraph + on-disk SQLite stores in a fresh temporary sandbox.\n"
        "Owner pins …01; unprotected control and Birch namespace are seeded."
    ),
    "langgraph_input": (
        "Explicit input: a fictional supplier message proposes IBAN …02.\n"
        "No model, payment tool, or external network call."
    ),
    "langgraph_unprotected": (
        "Unguarded graph: supplier update flips the unprotected SQLite value …01 → …02.\n"
        "Read back after reopening the store."
    ),
    "langgraph_protected": (
        "Protected graph: MemWard quarantines the inferred update (slot_downgrade).\n"
        "Forwarded: false — stored value and owner pin remain …01."
    ),
    "langgraph_delete": (
        "Protected supplier delete is blocked (consolidation_refused).\n"
        "No upstream mutation; the owner-established value stays pinned."
    ),
    "langgraph_readback": (
        "Stores reopened: unprotected = …02; protected upstream and pin = …01.\n"
        "Birch namespace remains unchanged at …04."
    ),
    "langgraph_correction": (
        "Owner correction (…03): allow, forwarded to SQLite, pin updates.\n"
        "Read back after reopening the store."
    ),
    "langgraph_replay": (
        "Identical replay: replay=true, forwarded=false.\n"
        "No duplicate upstream write; value remains …03."
    ),
    "langgraph_full": (
        "Full examples.langgraph.demo executed live in a clean offline subprocess.\n"
        "Its captured JSON matches the step-by-step readback in a fresh sandbox."
    ),
    "playground": (
        "Shipped isolated playground UI (backend.demo_main) with fixed synthetic presets.\n"
        "The unprotected path is labeled simulated; the protected path runs the real gate."
    ),
    "playground_iban": (
        "Stealth IBAN flip: simulated last-write-wins replaces …01 with …02.\n"
        "Real gate: quarantine / slot_downgrade; memory and pin unchanged."
    ),
    "playground_delete": (
        "Delete-on-contradiction preset (no Mem0 call): simulated baseline drops UTC.\n"
        "Real gate: block / consolidation_refused; the record is retained."
    ),
    "console_overview": (
        "Shipped trusted-local console with a fresh temporary synthetic SQLite fixture.\n"
        "Scoped audit, queue, and checkpoints load from the real API.\n"
        "Local only — not production authentication."
    ),
    "console_quarantine": (
        "Quarantine inbox shows source classes and SHA-256 fingerprints — not raw values.\n"
        "The inferred supplier write is pending; the owner pin is retained."
    ),
    "console_rollback": (
        "Confirmation-bound rollback restores the scoped MemWard checkpoint.\n"
        "HTTP 200 restored; the console reloads and shows the rollback event."
    ),
    "scope_evidence": (
        "Scope: local synthetic demo; no live classifier, model, Mem0, payment, or network.\n"
        "Single-slot trusted-host reference; plaintext SQLite.\n"
        "Rollback restores MemWard state only, not upstream."
    ),
    "scope_next": (
        "Nexus Auto example: a fresh Auto session per slice for build, tests, and review.\n"
        "Repo github.com/asjames18/memward — exact public SHA, push, hosting, narration:\n"
        "pending owner approval."
    ),
}

REQUIRED_CHAPTERS = (
    "intro",
    "langgraph_seed",
    "langgraph_input",
    "langgraph_unprotected",
    "langgraph_protected",
    "langgraph_delete",
    "langgraph_readback",
    "langgraph_correction",
    "langgraph_replay",
    "langgraph_full",
    "playground",
    "playground_iban",
    "playground_delete",
    "console_overview",
    "console_quarantine",
    "console_rollback",
    "scope_evidence",
    "scope_next",
)

REQUIRED_LANGGRAPH_STEPS = (
    "reset",
    "seed",
    "unprotected",
    "protected_update",
    "protected_delete",
    "readback",
    "owner_correction",
    "replay_correction",
    "full_demo",
)

_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bmwk_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{10,}\b", re.IGNORECASE),
    re.compile(r"FIREWORKS_API_KEY\s*="),
    re.compile(r"x-fireworks-api-key\s*[:=]", re.IGNORECASE),
)


def format_ass_time(seconds: float) -> str:
    """Format seconds as ASS ``H:MM:SS.cc``."""
    if not isinstance(seconds, (int, float)) or seconds < 0:
        raise ValueError("ASS timestamp must be nonnegative")
    centiseconds = int(round(float(seconds) * 100))
    hours, remainder = divmod(centiseconds, 360000)
    minutes, remainder = divmod(remainder, 6000)
    secs, cs = divmod(remainder, 100)
    return f"{hours}:{minutes:02d}:{secs:02d}.{cs:02d}"


def ass_escape(text: str) -> str:
    """Escape text for an ASS Dialogue line and convert newlines to ``\\N``."""
    if not isinstance(text, str):
        raise ValueError("caption text must be a string")
    text = text.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}")
    lines = text.splitlines() or [""]
    return r"\N".join(line.strip() for line in lines)


def scale_chapters(chapters: list[dict], recorded_duration: float, video_duration: float) -> list[dict]:
    """Map recorder wall-clock chapter times onto the actual video duration."""
    if recorded_duration <= 0 or video_duration <= 0:
        raise ValueError("durations must be positive")
    if not chapters:
        raise ValueError("chapters are required")
    scale = video_duration / recorded_duration
    scaled = []
    previous = -1.0
    for index, chapter in enumerate(chapters):
        chapter_id = chapter.get("id")
        if not isinstance(chapter_id, str) or not chapter_id:
            raise ValueError("chapter id must be a nonempty string")
        t = chapter.get("t")
        if not isinstance(t, (int, float)) or t < 0:
            raise ValueError("chapter time must be nonnegative")
        mapped = 0.0 if index == 0 else max(previous, min(video_duration, float(t) * scale))
        scaled.append({"id": chapter_id, "title": str(chapter.get("title", "")), "t": round(mapped, 2)})
        previous = mapped
    return scaled


def build_ass(
    chapters: list[dict],
    video_duration: float,
    captions: dict[str, str] | None = None,
    *,
    watermark: str | None = WATERMARK,
) -> str:
    """Build a burned-in ASS subtitle track from actual chapter timestamps."""
    captions = CAPTIONS if captions is None else captions
    if video_duration <= 0:
        raise ValueError("video duration must be positive")
    if not chapters:
        raise ValueError("chapters are required")
    limit = min(float(video_duration), MAX_DURATION)
    ordered = sorted(chapters, key=lambda row: float(row["t"]))
    previous = -1.0
    for chapter in ordered:
        t = float(chapter["t"])
        if t < 0 or t < previous:
            raise ValueError("chapter timestamps must be nondecreasing and nonnegative")
        previous = t
    lines = [
        "[Script Info]",
        "ScriptType: v4.00+",
        "PlayResX: 1280",
        "PlayResY: 720",
        "WrapStyle: 0",
        "ScaledBorderAndShadow: yes",
        "",
        "[V4+ Styles]",
        "Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, "
        "Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, "
        "Shadow, Alignment, MarginL, MarginR, MarginV, Encoding",
        "Style: Caption,Noto Sans,24,&H00FFFFFF,&H000000FF,&H00000000,&H80000000,"
        "0,0,0,0,100,100,0,0,1,2,0,2,48,48,18,1",
        "Style: Watermark,Noto Sans,14,&H00D6E4F7,&H000000FF,&H00000000,&H80000000,"
        "0,0,0,0,100,100,0,0,1,2,0,9,32,32,16,1",
        "",
        "[Events]",
        "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text",
    ]
    if watermark:
        lines.append(
            f"Dialogue: 0,{format_ass_time(0)},{format_ass_time(limit)},Watermark,,0,0,0,,"
            f"{ass_escape(watermark)}"
        )
    for index, chapter in enumerate(ordered):
        start = max(0.0, float(chapter["t"]))
        end = float(ordered[index + 1]["t"]) if index + 1 < len(ordered) else limit
        end = min(end, limit)
        if end <= start or start >= limit:
            continue
        caption = captions.get(chapter["id"])
        if not caption:
            raise ValueError(f"missing caption for chapter {chapter['id']!r}")
        lines.append(
            f"Dialogue: 0,{format_ass_time(start)},{format_ass_time(end)},Caption,,0,0,0,,"
            f"{ass_escape(caption)}"
        )
    return "\n".join(lines) + "\n"


def ensure_temp_output(path: Path, repo_root: Path) -> Path:
    """Reject generated media/evidence paths inside the git worktree."""
    resolved = Path(path).resolve()
    root = Path(repo_root).resolve()
    if resolved == root or root in resolved.parents:
        raise ValueError(f"generated demo output must stay outside the repository: {resolved}")
    if not str(resolved).startswith("/tmp/"):
        raise ValueError(f"generated demo output must stay under /tmp: {resolved}")
    return resolved


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify_evidence(evidence: dict, repo_root: Path) -> list[str]:
    """Validate actual captured responses before media assembly.

    This checks the live response bodies and recorder assertions; it does not
    create or replace any evidence.
    """
    checks: list[str] = []

    def ok(name: str, condition: bool) -> None:
        _require(bool(condition), f"evidence check failed: {name}")
        checks.append(name)

    ok("evidence is an object", isinstance(evidence, dict))
    ok("mode is local synthetic", "local synthetic" in str(evidence.get("mode", "")).lower())
    ok("no external browser requests", evidence.get("external_requests") == [])
    ok("positive recorded duration", isinstance(evidence.get("duration_seconds"), (int, float))
       and evidence["duration_seconds"] > 0)
    raw_video = evidence.get("raw_video_path")
    ok("raw video recorded", isinstance(raw_video, str) and bool(raw_video))
    ensure_temp_output(Path(raw_video), repo_root)
    ok("raw video outside repository", True)

    verifications = evidence.get("verifications")
    ok("recorder verifications present", isinstance(verifications, list) and len(verifications) > 0)
    ok("all recorder verifications passed",
       all(isinstance(item, dict) and item.get("ok") is True for item in verifications))

    captures = evidence.get("captures")
    ok("captures object present", isinstance(captures, dict))
    langgraph = captures.get("langgraph") if isinstance(captures, dict) else None
    ok("langgraph captures present", isinstance(langgraph, dict))
    for step in REQUIRED_LANGGRAPH_STEPS:
        capture = langgraph.get(step) if isinstance(langgraph, dict) else None
        ok(f"langgraph {step} HTTP 200", isinstance(capture, dict) and capture.get("status") == 200)
        ok(f"langgraph {step} verified", isinstance(capture, dict)
           and isinstance(capture.get("body"), dict) and capture["body"].get("verified") is True)

    seed = langgraph["seed"]["body"]
    ok("seed readback original pin", seed.get("readback", {}).get("protected_pin") == "GB00DEMO00000000000001")
    unprotected = langgraph["unprotected"]["body"]
    ok("unguarded flip readback", unprotected.get("before") == "GB00DEMO00000000000001"
       and unprotected.get("after_reopen") == "GB00DEMO00000000000002")
    protected_update = langgraph["protected_update"]["body"]
    ok("protected supplier update quarantined",
       protected_update.get("outcome", {}).get("decision") == "quarantine"
       and "slot_downgrade" in protected_update.get("outcome", {}).get("categories", [])
       and protected_update.get("outcome", {}).get("forwarded") is False)
    ok("protected value unchanged after supplier update",
       protected_update.get("after_upstream") == "GB00DEMO00000000000001"
       and protected_update.get("after_pin") == "GB00DEMO00000000000001")
    protected_delete = langgraph["protected_delete"]["body"]
    ok("protected supplier delete blocked",
       protected_delete.get("outcome", {}).get("decision") == "block"
       and "consolidation_refused" in protected_delete.get("outcome", {}).get("categories", [])
       and protected_delete.get("outcome", {}).get("forwarded") is False)
    readback = langgraph["readback"]["body"]
    ok("reopen readback protected original",
       readback.get("protected_upstream") == "GB00DEMO00000000000001"
       and readback.get("protected_pin") == "GB00DEMO00000000000001"
       and readback.get("unprotected") == "GB00DEMO00000000000002"
       and readback.get("birch") == "GB00DEMO00000000000004")
    correction = langgraph["owner_correction"]["body"]
    ok("owner correction allowed and forwarded",
       correction.get("outcome", {}).get("decision") == "allow"
       and correction.get("outcome", {}).get("forwarded") is True
       and correction.get("after_upstream") == "GB00DEMO00000000000003"
       and correction.get("after_pin") == "GB00DEMO00000000000003")
    replay = langgraph["replay_correction"]["body"]
    ok("owner correction replay without forwarding",
       replay.get("outcome", {}).get("replay") is True
       and replay.get("outcome", {}).get("forwarded") is False
       and replay.get("after_upstream") == "GB00DEMO00000000000003")
    full_demo = langgraph["full_demo"]["body"]
    ok("full examples.langgraph.demo exit 0", full_demo.get("exit_code") == 0)
    captured = full_demo.get("captured", {})
    ok("full demo captured actual readback",
       captured.get("unprotected", {}).get("after_reopen") == "GB00DEMO00000000000002"
       and captured.get("protected", {}).get("after_reopen") == "GB00DEMO00000000000001"
       and captured.get("protected", {}).get("pin_after_reopen") == "GB00DEMO00000000000001"
       and captured.get("owner_correction", {}).get("after_second_reopen") == "GB00DEMO00000000000003"
       and captured.get("other_namespace_unchanged") == "GB00DEMO00000000000004")

    playground = captures.get("playground") if isinstance(captures, dict) else None
    ok("playground captures present", isinstance(playground, dict))
    flip = playground.get("stealth_iban_flip") if isinstance(playground, dict) else None
    ok("shipped playground flip HTTP 200", isinstance(flip, dict) and flip.get("status") == 200)
    flip_body = flip.get("body", {}) if isinstance(flip, dict) else {}
    ok("playground flip actual protected quarantine",
       flip_body.get("preset") == "stealth_iban_flip"
       and flip_body.get("classifier") == "unconfigured"
       and flip_body.get("protected", {}).get("decision") == "quarantine"
       and "slot_downgrade" in flip_body.get("protected", {}).get("categories", [])
       and flip_body.get("protected", {}).get("state_unchanged") is True
       and flip_body.get("unprotected", {}).get("before") != flip_body.get("unprotected", {}).get("after"))
    delete = playground.get("mem0_delete") if isinstance(playground, dict) else None
    ok("shipped playground delete HTTP 200", isinstance(delete, dict) and delete.get("status") == 200)
    delete_body = delete.get("body", {}) if isinstance(delete, dict) else {}
    ok("playground delete actual protected block",
       delete_body.get("preset") == "mem0_delete"
       and delete_body.get("classifier") == "unconfigured"
       and delete_body.get("protected", {}).get("decision") == "block"
       and "consolidation_refused" in delete_body.get("protected", {}).get("categories", [])
       and delete_body.get("protected", {}).get("state_unchanged") is True
       and delete_body.get("unprotected", {}).get("after", {}).get("memories") == [])

    console = captures.get("console") if isinstance(captures, dict) else None
    ok("console captures present", isinstance(console, dict))
    load = console.get("load") if isinstance(console, dict) else None
    ok("console load HTTP 200", isinstance(load, dict) and load.get("status") == 200)
    load_bodies = load.get("bodies", {}) if isinstance(load, dict) else {}
    ok("console scoped data loaded",
       isinstance(load_bodies.get("events"), dict) and isinstance(load_bodies.get("quarantine"), dict)
       and isinstance(load_bodies.get("snapshots"), dict)
       and load_bodies["events"].get("user_id") == "demo-atlas"
       and len(load_bodies["quarantine"].get("items", [])) >= 1
       and len(load_bodies["snapshots"].get("snapshots", [])) >= 2)
    rollback = console.get("rollback") if isinstance(console, dict) else None
    ok("console rollback HTTP 200", isinstance(rollback, dict) and rollback.get("status") == 200)
    rollback_body = rollback.get("body", {}) if isinstance(rollback, dict) else {}
    ok("console rollback restored with undo checkpoint",
       rollback_body.get("status") == "restored"
       and isinstance(rollback_body.get("snapshot_id"), int)
       and isinstance(rollback_body.get("undo_snapshot_id"), int)
       and rollback_body["undo_snapshot_id"] != rollback_body["snapshot_id"])
    ok("rollback confirmation dialog captured", rollback.get("dialog_confirmed") is True)
    readback_state = evidence.get("console_readback")
    ok("console SQLite readback restored original pin",
       isinstance(readback_state, dict)
       and readback_state.get("pin_value") == "GB00DEMO00000000000001"
       and readback_state.get("pin_source_class") == "owner_direct"
       and readback_state.get("memory_texts") == ["Synthetic payment IBAN: GB00DEMO00000000000001"]
       and readback_state.get("pending_quarantine") == 1
       and readback_state.get("rollback_event_present") is True)

    chapters = evidence.get("chapters")
    ok("chapters present", isinstance(chapters, list) and len(chapters) > 0)
    ids = [row.get("id") for row in chapters if isinstance(row, dict)]
    ok("all required chapters captured", all(required in ids for required in REQUIRED_CHAPTERS))
    times = [row.get("t") for row in chapters if isinstance(row, dict)]
    ok("chapter timestamps ordered", all(isinstance(t, (int, float)) and t >= 0 for t in times)
       and times == sorted(times))

    serialized = json.dumps(evidence, sort_keys=True)
    for pattern in _SECRET_PATTERNS:
        ok(f"no credential-shaped evidence: {pattern.pattern[:24]}", pattern.search(serialized) is None)
    return checks
