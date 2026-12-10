"""Local history of offline report imports, without target URLs or report contents."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from contextlib import closing

HISTORY_PATH = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "recongraph" / "import-history.sqlite3"
RETENTION = 1000


def _connect(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=5)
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
    with closing(_connect(path or HISTORY_PATH)) as db, db:
        db.execute("INSERT INTO imports (imported_at, source, accepted, skipped, duplicates) VALUES (?, ?, ?, ?, ?)",
                   (summary["imported_at"], summary["source"], summary["accepted"],
                    summary["skipped"], summary.get("duplicates", 0)))
        db.execute("DELETE FROM imports WHERE id NOT IN (SELECT id FROM imports ORDER BY id DESC LIMIT ?)",
                   (RETENTION,))


def recent(limit=50, path=None):
    limit = max(1, min(RETENTION, int(limit)))
    with closing(_connect(path or HISTORY_PATH)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(
            "SELECT * FROM imports ORDER BY id DESC LIMIT ?", (limit,))]


def clear(path=None):
    with closing(_connect(path or HISTORY_PATH)) as db, db:
        db.execute("DELETE FROM imports")
