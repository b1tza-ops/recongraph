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
