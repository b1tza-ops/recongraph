"""Local history of offline report imports, without target URLs or report contents."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone

HISTORY_PATH = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "recongraph" / "import-history.sqlite3"
RETENTION = 1000


def _connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS imports (
            id INTEGER PRIMARY KEY, imported_at TEXT NOT NULL, source TEXT NOT NULL,
            accepted INTEGER NOT NULL, skipped INTEGER NOT NULL, duplicates INTEGER NOT NULL
        )""")
        db.commit()
        return db
    except Exception:
        db.close()
        raise


def record(summary, path=None):
    """Store metadata only; never store report paths, URLs or credentials."""
    from .external_tools import MAX_RESULTS, REPORT_ADAPTERS

    if not isinstance(summary, dict) or summary.get("source") not in REPORT_ADAPTERS:
        raise ValueError("Unsupported report format")
    counts = (summary["accepted"], summary["skipped"], summary.get("duplicates", 0))
    if any(type(count) is not int or count < 0 for count in counts) or sum(counts) > MAX_RESULTS:
        raise ValueError("Invalid import counts")
    timestamp = datetime.fromisoformat(summary["imported_at"])
    if timestamp.tzinfo is None:
        raise ValueError("Import timestamp must include a timezone")
    try:
        imported_at = timestamp.astimezone(timezone.utc).isoformat()
    except OverflowError as ex:
        raise ValueError("Import timestamp is out of range") from ex
    with closing(_connect(path or HISTORY_PATH)) as db, db:
        db.execute("INSERT INTO imports (imported_at, source, accepted, skipped, duplicates) VALUES (?, ?, ?, ?, ?)",
                   (imported_at, summary["source"], *counts))
        db.execute("DELETE FROM imports WHERE id NOT IN (SELECT id FROM imports ORDER BY id DESC LIMIT ?)",
                   (RETENTION,))


def recent(limit=50, path=None):
    limit = max(1, min(RETENTION, int(limit)))
    with closing(_connect(path or HISTORY_PATH)) as db:
        return _recent(db, limit)


def _recent(db, limit):
    return [dict(row) for row in db.execute(
        "SELECT * FROM imports ORDER BY id DESC LIMIT ?", (limit,))]


def overview(limit=20, path=None):
    """Summarise the retained history and return recent records from the same snapshot."""
    limit = max(1, min(RETENTION, int(limit)))
    with closing(_connect(path or HISTORY_PATH)) as db, db:
        db.execute("BEGIN")
        by_tool = [dict(row) for row in db.execute("""
            SELECT source, COUNT(*) AS imports, SUM(accepted) AS accepted, SUM(skipped) AS skipped,
                   SUM(duplicates) AS duplicates
            FROM imports GROUP BY source ORDER BY source
        """)]
        return {"by_tool": by_tool, "recent": _recent(db, limit)}


def clear(path=None):
    with closing(_connect(path or HISTORY_PATH)) as db, db:
        db.execute("DELETE FROM imports")
