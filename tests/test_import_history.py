from recongraph import import_history as history


def test_history_retention_and_clear(tmp_path, monkeypatch):
    path = tmp_path / "history.sqlite3"
    monkeypatch.setattr(history, "RETENTION", 2)
    for count in range(3):
        history.record({"imported_at": "2026-01-01T00:00:00+00:00",
                        "source": "ffuf", "accepted": count, "skipped": 0,
                        "duplicates": 1, "target": "not stored"}, path)
    rows = history.recent(path=path)
    assert [row["accepted"] for row in rows] == [2, 1]
    assert "target" not in rows[0]
    assert len(history.recent(1, path)) == 1
    history.clear(path)
    assert history.recent(path=path) == []


def test_overview_includes_existing_records_and_full_retained_totals(tmp_path):
    import sqlite3

    path = tmp_path / "history.sqlite3"
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE imports (
                id INTEGER PRIMARY KEY, imported_at TEXT NOT NULL, source TEXT NOT NULL,
                accepted INTEGER NOT NULL, skipped INTEGER NOT NULL, duplicates INTEGER NOT NULL
            );
            INSERT INTO imports VALUES
                (1, '2026-01-01T00:00:00+00:00', 'ffuf', 2, 1, 0),
                (2, '2026-01-02T00:00:00+00:00', 'gobuster', 5, 2, 3);
        """)
    history.record({"imported_at": "2026-01-03T01:00:00+01:00", "source": "ffuf",
                    "accepted": 6, "skipped": 2, "duplicates": 4}, path)
    overview = history.overview(1, path)
    assert overview["by_tool"] == [
        {"source": "ffuf", "imports": 2, "accepted": 8, "skipped": 3, "duplicates": 4},
        {"source": "gobuster", "imports": 1, "accepted": 5, "skipped": 2, "duplicates": 3},
    ]
    assert overview["recent"] == history.recent(1, path)
    assert overview["recent"][0]["imported_at"] == "2026-01-03T00:00:00+00:00"


def test_record_rejects_invalid_metadata(tmp_path):
    import pytest

    path = tmp_path / "history.sqlite3"
    summary = {"imported_at": "2026-01-01T00:00:00+00:00", "source": "ffuf",
               "accepted": 2, "skipped": 0, "duplicates": 1}
    for change in ({"source": "https://private.test"}, {"accepted": True},
                   {"duplicates": -1}, {"skipped": 10001}, {"imported_at": "2026-01-01"}):
        with pytest.raises(ValueError):
            history.record({**summary, **change}, path)
    assert history.recent(path=path) == []


def test_assessment_snapshots_have_separate_retention_and_exclude_graph_data(tmp_path, monkeypatch):
    import pytest

    path = tmp_path / "history.sqlite3"
    monkeypatch.setattr(history, "RETENTION", 2)
    history.record({"imported_at": "2026-01-01T00:00:00+00:00", "source": "ffuf", "accepted": 1, "skipped": 0}, path)

    for count in (2, 3, 4):
        history.record_assessment({
            "entities": count,
            "unverified_observations": 1,
            "categories": [{"id": "leaked_secret", "affected_entities": 1, "title": "private note"}],
            "url": "https://private.test",
        }, path)
    all_history = history.overview(path=path)
    assert [snapshot["entities"] for snapshot in all_history["assessments"]] == [4, 3]
    assert all(snapshot["findings"] == {"leaked_secret": 1} for snapshot in all_history["assessments"])
    assert len(all_history["recent"]) == 1
    assert b"private" not in path.read_bytes()
    history.clear(path)
    assert history.overview(path=path)["assessments"] == all_history["assessments"]
    with pytest.raises(ValueError, match="Invalid finding"):
        history.record_assessment({"entities": 1, "unverified_observations": 0,
                                   "categories": [{"id": "unknown", "affected_entities": 1}]}, path)
    assert history.recent(path=path) == []
