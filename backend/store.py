"""Opt-in, user-scoped SQLite storage. The HTTP app does not use it."""

import json
import sqlite3
from contextlib import closing, contextmanager
from os import PathLike, fspath
from pathlib import Path


class Store:
    def __init__(self, path: str | PathLike[str]):
        raw_path = fspath(path)
        if raw_path in ("", ":memory:"):
            raise ValueError("Store requires an on-disk database path")
        self._path = Path(raw_path).absolute()
        with self._connect() as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise RuntimeError("Could not enable SQLite WAL mode")
            db.executescript("""
                BEGIN;
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                    decision TEXT NOT NULL CHECK (decision IN ('allow', 'redact', 'quarantine', 'block')),
                    risk_score REAL NOT NULL CHECK (risk_score BETWEEN 0 AND 1)
                );
                CREATE INDEX IF NOT EXISTS audit_user_order ON audit_events (user_id, id);
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    state TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS quarantine_items (
                    id INTEGER PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS quarantine_user_order ON quarantine_items (user_id, id);
                COMMIT;
            """)

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self._path)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    @staticmethod
    def _check_user_id(user_id: str):
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("user_id must be a nonblank string")

    def append_audit_event(self, user_id: str, *, decision: str, risk_score: float) -> int:
        """Record only verdict metadata and return the event ID."""
        self._check_user_id(user_id)
        if decision not in ("allow", "redact", "quarantine", "block"):
            raise ValueError("invalid audit decision")
        if type(risk_score) not in (int, float) or not 0 <= risk_score <= 1:
            raise ValueError("risk_score must be a number between 0 and 1")
        with self._connect() as db:
            return db.execute(
                "INSERT INTO audit_events (user_id, decision, risk_score) VALUES (?, ?, ?)",
                (user_id, decision, risk_score),
            ).lastrowid

    def list_audit_events(self, user_id: str) -> list[dict]:
        self._check_user_id(user_id)
        with self._connect() as db:
            return [dict(row) for row in db.execute(
                "SELECT id, created_at, decision, risk_score FROM audit_events "
                "WHERE user_id = ? ORDER BY id", (user_id,)
            )]

    def save_snapshot(self, user_id: str, state: object) -> int:
        """Save a new JSON snapshot; never update an existing one."""
        self._check_user_id(user_id)
        encoded = json.dumps(state, allow_nan=False)
        with self._connect() as db:
            return db.execute(
                "INSERT INTO snapshots (user_id, state) VALUES (?, ?)", (user_id, encoded)
            ).lastrowid

    def read_snapshot(self, user_id: str, snapshot_id: int) -> dict | None:
        self._check_user_id(user_id)
        if type(snapshot_id) is not int or not 0 < snapshot_id < 2**63:
            raise ValueError("snapshot_id must be a positive SQLite integer ID")
        with self._connect() as db:
            row = db.execute(
                "SELECT id, state FROM snapshots WHERE user_id = ? AND id = ?",
                (user_id, snapshot_id),
            ).fetchone()
        return None if row is None else {"id": row["id"], "state": json.loads(row["state"])}

    def enqueue_quarantine_item(self, user_id: str, payload: object) -> int:
        """Explicitly save a pending JSON payload and return its ID."""
        self._check_user_id(user_id)
        encoded = json.dumps(payload, allow_nan=False)
        with self._connect() as db:
            return db.execute(
                "INSERT INTO quarantine_items (user_id, payload) VALUES (?, ?)",
                (user_id, encoded),
            ).lastrowid

    def list_pending_quarantine_items(self, user_id: str) -> list[dict]:
        self._check_user_id(user_id)
        with self._connect() as db:
            return [{"id": row["id"], "payload": json.loads(row["payload"])} for row in db.execute(
                "SELECT id, payload FROM quarantine_items WHERE user_id = ? ORDER BY id",
                (user_id,),
            )]
