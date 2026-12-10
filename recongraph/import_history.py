"""Local history for completed report imports and saved assessment snapshots."""
from __future__ import annotations

import json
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
        db.execute("""CREATE TABLE IF NOT EXISTS assessments (
            id INTEGER PRIMARY KEY, saved_at TEXT NOT NULL, entities INTEGER NOT NULL,
            unverified_observations INTEGER NOT NULL, findings TEXT NOT NULL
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


def record_assessment(summary, path=None):
    """Save aggregate counters from an assessment. Discard all graph and free-text fields."""
    from .assessment import CATEGORIES

    entities = summary["entities"]
    unverified = summary["unverified_observations"]
    if type(entities) is not int or type(unverified) is not int or not 0 <= unverified <= entities:
        raise ValueError("Invalid assessment counts")
    valid_ids = {category.id for category in CATEGORIES}
    findings = {}
    for category in summary["categories"]:
        category_id = category["id"]
        count = category["affected_entities"]
        if category_id not in valid_ids or type(count) is not int or not 0 < count <= entities:
            raise ValueError("Invalid finding category or count")
        findings[category_id] = count
    with closing(_connect(path or HISTORY_PATH)) as db, db:
        db.execute("INSERT INTO assessments (saved_at, entities, unverified_observations, findings) VALUES (?, ?, ?, ?)",
                   (datetime.now(timezone.utc).isoformat(), entities, unverified, json.dumps(findings)))
        db.execute("DELETE FROM assessments WHERE id NOT IN (SELECT id FROM assessments ORDER BY id DESC LIMIT ?)",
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
        assessments = [dict(row) for row in db.execute(
            "SELECT * FROM assessments ORDER BY id DESC LIMIT ?", (limit,))]
        for snapshot in assessments:
            try:
                findings = json.loads(snapshot["findings"])
            except (ValueError, TypeError, RecursionError) as ex:
                raise sqlite3.DataError("Invalid saved assessment findings") from ex
            if not isinstance(findings, dict) or any(type(count) is not int for count in findings.values()):
                raise sqlite3.DataError("Invalid saved assessment findings")
            snapshot["findings"] = findings
        return {"by_tool": by_tool, "recent": _recent(db, limit), "assessments": assessments}


def clear(path=None):
    with closing(_connect(path or HISTORY_PATH)) as db, db:
        db.execute("DELETE FROM imports")
