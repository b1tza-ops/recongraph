"""Disk cache for transform results (~/.cache/recongraph/results.sqlite)."""
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

CACHE_PATH = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "recongraph" / "results.sqlite"
TTL = 12 * 3600  # seconds

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None


def _db() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(CACHE_PATH, check_same_thread=False)
        _conn.execute("CREATE TABLE IF NOT EXISTS results (k TEXT PRIMARY KEY, ts REAL, data TEXT)")
    return _conn


def _key(etype: str, value: str, name: str) -> str:
    return f"{etype}|{value.strip().lower()}|{name}"


def get(etype: str, value: str, name: str, ttl: float = TTL):
    with _lock:
        row = _db().execute("SELECT ts, data FROM results WHERE k = ?", (_key(etype, value, name),)).fetchone()
    if row and time.time() - row[0] < ttl:
        return json.loads(row[1]), row[0]
    return None


def put(etype: str, value: str, name: str, data: dict) -> None:
    with _lock:
        _db().execute("INSERT OR REPLACE INTO results VALUES (?, ?, ?)",
                      (_key(etype, value, name), time.time(), json.dumps(data, default=str)))
        _db().commit()


def clear() -> int:
    with _lock:
        n = _db().execute("DELETE FROM results").rowcount
        _db().commit()
    return n
