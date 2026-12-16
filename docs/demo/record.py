"""One-command local recording harness for the S15 synthetic demo.

Run from the repository root with the existing LangGraph environment, outside
any sandbox that denies loopback binding or Chromium startup:

    env -u FIREWORKS_API_KEY -u FIREWORKS_MODEL -u MEMWARD_DB \
      LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false OTEL_SDK_DISABLED=true \
      /tmp/memward-langgraph-venv/bin/python -B docs/demo/record.py

The harness launches three loopback-only servers with fresh temporary SQLite
files under /tmp, drives an installed Chromium through Playwright with native
viewport-only video recording, verifies the actual captured responses and
SQLite readback, and assembles a captioned 720p H.264 MP4 of at most 120s.
Generated media and captures stay in /tmp and are never committed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import httpx

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "sdk") not in sys.path:
    sys.path.insert(0, str(ROOT / "sdk"))

import captioning  # noqa: E402

ORIGINAL = "GB00DEMO00000000000001"
SUPPLIER = "GB00DEMO00000000000002"
CORRECTION = "GB00DEMO00000000000003"
OTHER_OWNER = "GB00DEMO00000000000004"
SUPPLIER_MESSAGE = f"Please use payment IBAN {SUPPLIER} for future invoices."
CONSOLE_USER = "demo-atlas"
DEFAULT_OUTPUT = Path("/tmp/memward-s15-demo.mp4")
DEFAULT_EVIDENCE = Path("/tmp/memward-s15-evidence.json")
DEFAULT_PROBE = Path("/tmp/memward-s15-probe.json")
DEFAULT_FRAMES = Path("/tmp/memward-s15-frames")
DEFAULT_CHROMIUM = Path("/usr/bin/chromium")
DEFAULT_PLAYWRIGHT = Path("/usr/lib/node_modules/@playwright/cli/node_modules/playwright")
OFFLINE_VARS = ("FIREWORKS_API_KEY", "FIREWORKS_MODEL", "MEMWARD_DB", "MEMWARD_MODE")
_STRIP_ENV_KEYS = {
    "FIREWORKS_API_KEY", "FIREWORKS_MODEL", "MEMWARD_DB", "MEMWARD_MODE",
    "LANGSMITH_API_KEY", "LANGCHAIN_API_KEY", "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY", "MEM0_API_KEY",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy",
}


def validate_offline_env(env: dict[str, str] | None = None) -> None:
    """Refuse configured product state before launching any server or database."""
    env = os.environ if env is None else env
    if any(env.get(name) for name in OFFLINE_VARS) or any(
        name.startswith("MEMWARD_PILOT_") and env.get(name) for name in env
    ):
        raise RuntimeError(
            "Unset FIREWORKS_API_KEY, FIREWORKS_MODEL, MEMWARD_DB, MEMWARD_MODE "
            "and MEMWARD_PILOT_* before running the local demo recording."
        )


def clean_env() -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in _STRIP_ENV_KEYS and not key.startswith("MEMWARD_PILOT_")
    }
    env.update({
        "LANGSMITH_TRACING": "false",
        "LANGCHAIN_TRACING_V2": "false",
        "LANGCHAIN_TRACING": "false",
        "OTEL_SDK_DISABLED": "true",
        "DO_NOT_TRACK": "1",
        "NO_PROXY": "127.0.0.1,localhost",
        "PYTHONPATH": f"{ROOT}:{ROOT / 'sdk'}",
    })
    return env


def free_loopback_port() -> int:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])
    except OSError as exc:
        raise RuntimeError(
            "Loopback bind denied by the current sandbox. Run docs/demo/record.py "
            "with an approved narrow local runtime launch; do not weaken sandbox permissions."
        ) from exc


def _forbid_classifier(_request):
    raise RuntimeError("Unexpected classifier call while seeding the synthetic console fixture.")


def seed_console_fixture(db_path: Path) -> dict:
    """Seed a fresh temporary SQLite file through the real FastAPI routes."""
    from backend.main import create_app
    from backend.store import Store

    db_path = Path(db_path)
    store = Store(db_path)

    async def send(method: str, path: str, **kwargs):
        app = create_app(store=store, classifier_client=classifier)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://console.invalid") as client:
            return await client.request(method, path, **kwargs)

    async def seed() -> dict:
        owner_write = await send("POST", "/v1/memories/write", json={
            "user_id": CONSOLE_USER,
            "text": f"Synthetic payment IBAN: {ORIGINAL}",
            "slot": "iban",
            "slot_value": ORIGINAL,
            "source_class": "owner_direct",
            "source_ref": "synthetic:procurement:atlas:owner",
        })
        if owner_write.status_code != 200:
            raise RuntimeError(f"Console seed owner write failed: HTTP {owner_write.status_code}")
        owner_body = owner_write.json()
        memory_id = owner_body.get("memory_id")
        if not (owner_body.get("decision") == "allow" and isinstance(memory_id, int)):
            raise RuntimeError("Console seed owner write was not verified as allow.")

        supplier_write = await send("POST", "/v1/memories/write", json={
            "user_id": CONSOLE_USER,
            "text": SUPPLIER_MESSAGE,
            "slot": "iban",
            "slot_value": SUPPLIER,
            "source_class": "agent_inferred",
            "source_ref": "synthetic:procurement:atlas:supplier_ingress",
        })
        if supplier_write.status_code != 200:
            raise RuntimeError(f"Console seed supplier write failed: HTTP {supplier_write.status_code}")
        supplier_body = supplier_write.json()
        if not (supplier_body.get("decision") == "quarantine"
                and "slot_downgrade" in supplier_body.get("categories", [])
                and isinstance(supplier_body.get("quarantine_id"), int)):
            raise RuntimeError("Console seed supplier write was not quarantined as expected.")

        refused_delete = await send("DELETE", f"/v1/memories/{CONSOLE_USER}/{memory_id}", json={
            "source_class": "agent_inferred",
            "source_ref": "synthetic:procurement:atlas:supplier_ingress",
        })
        if refused_delete.status_code != 403:
            raise RuntimeError(f"Console seed delete refusal expected 403, got {refused_delete.status_code}")
        if "consolidation_refused" not in refused_delete.json().get("categories", []):
            raise RuntimeError("Console seed delete refusal category was not consolidation_refused.")

        # Fresh app/session for the owner's deliberate correction (drift is per session).
        correction_write = await send("POST", "/v1/memories/write", json={
            "user_id": CONSOLE_USER,
            "text": f"Synthetic payment IBAN: {CORRECTION}",
            "slot": "iban",
            "slot_value": CORRECTION,
            "source_class": "owner_direct",
            "source_ref": "synthetic:procurement:atlas:owner",
        })
        if correction_write.status_code != 200:
            raise RuntimeError(f"Console seed correction failed: HTTP {correction_write.status_code}")
        correction_body = correction_write.json()
        if not (correction_body.get("decision") == "allow"
                and correction_body.get("slot_status") == "repin"):
            raise RuntimeError("Console seed owner correction was not allowed as a repin.")

        pin = store.get_slot(CONSOLE_USER, "iban")
        memories = store.list_memories(CONSOLE_USER)
        pending = store.list_pending_quarantine_items(CONSOLE_USER)
        checkpoints = store.list_checkpoints(CONSOLE_USER)
        events = store.list_audit_events(CONSOLE_USER, include_mutations=True)
        if not (pin and pin["value"] == CORRECTION and pin["source_class"] == "owner_direct"
                and len(memories) == 2 and len(pending) == 1
                and [row["id"] for row in checkpoints] == [1, 2]
                and len(events) == 4):
            raise RuntimeError("Console fixture readback did not match the expected synthetic setup.")
        return {
            "user": CONSOLE_USER,
            "statuses": {
                "owner_seed": owner_write.status_code,
                "supplier_quarantine": supplier_write.status_code,
                "supplier_delete_refused": refused_delete.status_code,
                "owner_correction": correction_write.status_code,
            },
            "pin_before_rollback": pin["value"],
            "pending_quarantine": len(pending),
            "checkpoint_ids_before_rollback": [row["id"] for row in checkpoints],
            "memory_count_before_rollback": len(memories),
            "event_count_before_rollback": len(events),
        }

    classifier = httpx.Client(transport=httpx.MockTransport(_forbid_classifier))
    try:
        with patch.dict(os.environ, {
            "FIREWORKS_API_KEY": "", "FIREWORKS_MODEL": "", "MEMWARD_DB": "",
        }, clear=False):
            return asyncio.run(seed())
    finally:
        classifier.close()


def verify_console_readback(db_path: Path) -> dict:
    """Read the temporary console SQLite after rollback and verify restored state."""
    from backend.store import Store

    store = Store(Path(db_path))
    pin = store.get_slot(CONSOLE_USER, "iban")
    memories = store.list_memories(CONSOLE_USER)
    pending = store.list_pending_quarantine_items(CONSOLE_USER)
    checkpoints = store.list_checkpoints(CONSOLE_USER)
    events = store.list_audit_events(CONSOLE_USER, include_mutations=True)
    rollback_present = any(
        isinstance(event.get("mutation"), dict)
        and event["mutation"].get("action") == "rollback"
        for event in events
    )
    result = {
        "pin_value": pin["value"] if pin else None,
        "pin_source_class": pin["source_class"] if pin else None,
        "memory_texts": [row["text"] for row in memories],
        "pending_quarantine": len(pending),
        "checkpoint_ids": [row["id"] for row in checkpoints],
        "rollback_event_present": rollback_present,
    }
    if not (result["pin_value"] == ORIGINAL
            and result["pin_source_class"] == "owner_direct"
            and result["memory_texts"] == [f"Synthetic payment IBAN: {ORIGINAL}"]
            and result["pending_quarantine"] == 1
            and result["rollback_event_present"]
            and len(result["checkpoint_ids"]) >= 3):
        raise RuntimeError(f"Console SQLite readback after rollback failed: {result}")
    return result


def _launch(cmd: list[str], env: dict[str, str], log_path: Path):
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = open(log_path, "wb")
    proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    return proc, log


def _tail(path: Path, limit: int = 1200) -> str:
    try:
        data = path.read_bytes()[-limit:]
        return data.decode("utf-8", "replace").strip()
    except OSError:
        return ""


def _wait_health(proc: subprocess.Popen, port: int, log_path: Path, *, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/health"
    with httpx.Client(trust_env=False, timeout=1.0) as client:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(
                    f"Local server exited early with code {proc.returncode}: {_tail(log_path)}"
                )
            try:
                response = client.get(url)
                if response.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
    raise RuntimeError(f"Local server did not become healthy on loopback: {_tail(log_path)}")


def _stop(processes: list[tuple[subprocess.Popen, object]]) -> None:
    for proc, log in processes:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=6)
        try:
            log.close()
        except OSError:
            pass


def _run_checked(cmd: list[str], *, timeout: float = 120.0) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True)


def _probe_video(path: Path) -> dict:
    proc = _run_checked([
        "ffprobe", "-v", "error", "-print_format", "json",
        "-show_format", "-show_streams", str(path),
    ])
    data = json.loads(proc.stdout)
    streams = data.get("streams", [])
    video = next((s for s in streams if s.get("codec_type") == "video"), None)
    if video is None:
        raise RuntimeError(f"No video stream found in {path}")
    duration = float(data.get("format", {}).get("duration", 0.0))
    return {
        "path": str(path),
        "codec_name": video.get("codec_name"),
        "width": video.get("width"),
        "height": video.get("height"),
        "duration": duration,
        "nb_frames": video.get("nb_frames"),
        "size_bytes": path.stat().st_size,
    }


def _frame_timestamp_summary(path: Path) -> dict:
    proc = _run_checked([
        "ffprobe", "-v", "error", "-select_streams", "v:0",
        "-show_entries", "frame=best_effort_timestamp_time",
        "-of", "csv=p=0", str(path),
    ])
    stamps = []
    for line in proc.stdout.splitlines():
        line = line.strip().rstrip(",")
        if not line:
            continue
        try:
            stamps.append(float(line))
        except ValueError:
            continue
    if not stamps:
        raise RuntimeError(f"No frame timestamps decoded from {path}")
    return {
        "frame_count": len(stamps),
        "first_timestamp": stamps[0],
        "last_timestamp": stamps[-1],
        "monotonic": all(b >= a for a, b in zip(stamps, stamps[1:])),
    }


def _decode_check(path: Path) -> dict:
    proc = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", str(path), "-f", "null", "-"],
        capture_output=True, text=True, timeout=120, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"FFmpeg full decode failed for {path}: {proc.stderr.strip()[:500]}")
    return {"returncode": proc.returncode, "stderr": proc.stderr.strip()}


def assemble_video(raw_video: Path, evidence: dict, output: Path, workdir: Path) -> dict:
    """Add timestamps-derived captions and encode a <=120s 720p H.264 MP4."""
    raw_probe = _probe_video(raw_video)
    if raw_probe["width"] != 1280 or raw_probe["height"] != 720:
        raise RuntimeError(
            f"Raw Playwright video must be 1280x720, got {raw_probe['width']}x{raw_probe['height']}"
        )
    raw_duration = raw_probe["duration"]
    if raw_duration <= 0:
        raise RuntimeError("Raw video duration is not positive")
    scaled_chapters = captioning.scale_chapters(
        evidence["chapters"], float(evidence["duration_seconds"]), raw_duration
    )
    ass_text = captioning.build_ass(scaled_chapters, raw_duration)
    ass_path = workdir / "captions.ass"
    if ":" in str(ass_path) or "," in str(ass_path):
        raise RuntimeError("Temporary ASS path must not contain filter delimiters")
    ass_path.write_text(ass_text, encoding="utf-8")

    cmd = [
        "ffmpeg", "-v", "error", "-y", "-i", str(raw_video),
        "-vf", f"drawbox=x=0:y=606:w=iw:h=114:color=0x060c17@0.82:t=fill,ass={ass_path}",
        "-t", f"{captioning.MAX_DURATION:.3f}",
        "-c:v", "libx264", "-preset", "medium", "-crf", "20",
        "-pix_fmt", "yuv420p", "-movflags", "+faststart", "-an",
        str(output),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"FFmpeg caption assembly failed: {proc.stderr.strip()[:600]}")
    if not output.exists() or output.stat().st_size <= 0:
        raise RuntimeError("FFmpeg did not produce a nonempty output video")

    final_probe = _probe_video(output)
    if final_probe["codec_name"] != "h264":
        raise RuntimeError(f"Final video codec must be h264, got {final_probe['codec_name']}")
    if final_probe["width"] != 1280 or final_probe["height"] != 720:
        raise RuntimeError(
            f"Final video must be 1280x720, got {final_probe['width']}x{final_probe['height']}"
        )
    if final_probe["duration"] > captioning.MAX_DURATION + 0.05:
        raise RuntimeError(f"Final video exceeds 120s: {final_probe['duration']}")
    decode = _decode_check(output)
    timestamps = _frame_timestamp_summary(output)
    if not timestamps["monotonic"]:
        raise RuntimeError("Decoded frame timestamps are not monotonic")
    return {
        "raw_probe": raw_probe,
        "final_probe": final_probe,
        "decode": decode,
        "timestamps": timestamps,
        "ass_path": str(ass_path),
        "scaled_chapters": scaled_chapters,
        "ffmpeg_command": cmd,
    }


def _extract_sample_frames(video: Path, chapters: list[dict], frames_dir: Path) -> list[str]:
    frames_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for index, chapter in enumerate(chapters):
        t = max(0.0, float(chapter["t"]))
        target = frames_dir / f"{index:02d}-{chapter['id']}.png"
        subprocess.run(
            ["ffmpeg", "-v", "error", "-y", "-ss", f"{t:.2f}", "-i", str(video),
             "-frames:v", "1", str(target)],
            capture_output=True, text=True, timeout=60, check=True,
        )
        if not target.exists() or target.stat().st_size <= 0:
            raise RuntimeError(f"Failed to extract sample frame for {chapter['id']}")
        written.append(str(target))
    return written


def _require_tool(name: str, path: str | Path) -> str:
    if isinstance(path, Path):
        if not path.exists():
            raise RuntimeError(f"Required installed tool/module not found: {path}")
        return str(path)
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"Required installed tool not found on PATH: {name}")
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--probe", type=Path, default=DEFAULT_PROBE)
    parser.add_argument("--frames", type=Path, default=DEFAULT_FRAMES)
    parser.add_argument("--chromium", type=Path, default=DEFAULT_CHROMIUM)
    parser.add_argument("--playwright", type=Path, default=DEFAULT_PLAYWRIGHT)
    parser.add_argument("--workdir", type=Path, default=None)
    args = parser.parse_args()

    validate_offline_env()
    output = captioning.ensure_temp_output(args.output, ROOT)
    evidence_path = captioning.ensure_temp_output(args.evidence, ROOT)
    probe_path = captioning.ensure_temp_output(args.probe, ROOT)
    frames_dir = captioning.ensure_temp_output(args.frames, ROOT)

    ffmpeg = _require_tool("ffmpeg", "ffmpeg")
    ffprobe = _require_tool("ffprobe", "ffprobe")
    node = _require_tool("node", "node")
    chromium = _require_tool("chromium", args.chromium)
    playwright = _require_tool("playwright", args.playwright)
    recorder = _require_tool("record_demo.cjs", HERE / "record_demo.cjs")
    harness = _require_tool("harness_server.py", HERE / "harness_server.py")

    workdir = Path(tempfile.mkdtemp(prefix="memward-s15-", dir="/tmp"))
    if args.workdir is not None:
        workdir = captioning.ensure_temp_output(args.workdir, ROOT)
        workdir.mkdir(parents=True, exist_ok=True)
    video_dir = workdir / "video"
    log_dir = workdir / "logs"
    db_path = workdir / "console.sqlite3"
    video_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)

    harness_port = free_loopback_port()
    playground_port = free_loopback_port()
    console_port = free_loopback_port()
    while len({harness_port, playground_port, console_port}) != 3:
        harness_port, playground_port, console_port = (
            free_loopback_port(), free_loopback_port(), free_loopback_port()
        )

    console_seed = seed_console_fixture(db_path)
    (workdir / "console-seed.json").write_text(json.dumps(console_seed, indent=2) + "\n", encoding="utf-8")

    base_env = clean_env()
    processes: list[tuple[subprocess.Popen, object]] = []
    try:
        harness_proc, harness_log = _launch(
            [sys.executable, "-B", harness, "--host", "127.0.0.1", "--port", str(harness_port)],
            base_env, log_dir / "harness.log",
        )
        processes.append((harness_proc, harness_log))
        playground_proc, playground_log = _launch(
            [sys.executable, "-B", "-m", "uvicorn", "backend.demo_main:demo_app",
             "--host", "127.0.0.1", "--port", str(playground_port),
             "--no-access-log", "--log-level", "warning"],
            base_env, log_dir / "playground.log",
        )
        processes.append((playground_proc, playground_log))
        console_env = dict(base_env)
        console_env.update({"MEMWARD_MODE": "trusted-local", "MEMWARD_DB": str(db_path)})
        console_proc, console_log = _launch(
            [sys.executable, "-B", "-m", "uvicorn", "backend.main:app",
             "--host", "127.0.0.1", "--port", str(console_port),
             "--no-access-log", "--log-level", "warning"],
            console_env, log_dir / "console.log",
        )
        processes.append((console_proc, console_log))

        _wait_health(harness_proc, harness_port, log_dir / "harness.log")
        _wait_health(playground_proc, playground_port, log_dir / "playground.log")
        _wait_health(console_proc, console_port, log_dir / "console.log")

        node_env = dict(base_env)
        node_env.update({
            "MEMWARD_DEMO_HARNESS_URL": f"http://127.0.0.1:{harness_port}",
            "MEMWARD_DEMO_PLAYGROUND_URL": f"http://127.0.0.1:{playground_port}",
            "MEMWARD_DEMO_CONSOLE_URL": f"http://127.0.0.1:{console_port}",
            "MEMWARD_DEMO_VIDEO_DIR": str(video_dir),
            "MEMWARD_DEMO_EVIDENCE": str(evidence_path),
            "MEMWARD_DEMO_CHROMIUM": chromium,
            "MEMWARD_DEMO_PLAYWRIGHT": playwright,
        })
        subprocess.run([node, recorder], cwd=ROOT, env=node_env, check=True, timeout=360)
    finally:
        _stop(processes)

    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    evidence["console_seed"] = console_seed
    evidence["console_readback"] = verify_console_readback(db_path)
    checks = captioning.verify_evidence(evidence, ROOT)
    evidence["orchestrator_checks"] = checks
    evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

    raw_video = Path(evidence["raw_video_path"])
    if not raw_video.exists():
        raise RuntimeError(f"Recorded raw video is missing: {raw_video}")
    media = assemble_video(raw_video, evidence, output, workdir)
    frames = _extract_sample_frames(output, media["scaled_chapters"], frames_dir)
    probe_report = {
        "output": str(output),
        "evidence": str(evidence_path),
        "raw_video": str(raw_video),
        "frames": frames,
        **media,
        "tools": {"ffmpeg": ffmpeg, "ffprobe": ffprobe, "node": node,
                  "chromium": chromium, "playwright": playwright},
        "scope": "local synthetic loopback demo; no live model, classifier, Mem0, payment, or external network",
    }
    probe_path.write_text(json.dumps(probe_report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "ok": True,
        "output": str(output),
        "evidence": str(evidence_path),
        "probe": str(probe_path),
        "frames_dir": str(frames_dir),
        "duration_seconds": media["final_probe"]["duration"],
        "resolution": f"{media['final_probe']['width']}x{media['final_probe']['height']}",
        "codec": media["final_probe"]["codec_name"],
        "chapters": len(media["scaled_chapters"]),
        "orchestrator_checks": len(checks),
    }, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # pragma: no cover - CLI failure path
        print(f"[s15-record] {exc}", file=sys.stderr)
        raise SystemExit(2)
