import json

import pytest

from recongraph import external_tools as ext


def test_import_filters_scope_and_marks_unverified(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"results": [
        {"url": "https://example.test/docs", "status": 200},
        {"url": "https://other.test/docs", "status": 200},
        {"url": "https://example.test:8443/docs", "status": 200},
        {"url": "https://example.test/docs?token=secret", "status": 200},
        {"url": "https://example.test/invalid", "status": True},
    ]}))
    result = ext.import_ffuf(path, "https://example.test")
    assert len(result.children) == 1
    assert result.children[0][0].props["verification"] == "unverified"
    assert result.props["external_import"]["skipped"] == 4


def test_empty_scope_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "")
    with pytest.raises(ValueError, match="explicit matching scope"):
        ext.import_ffuf(tmp_path / "missing.json", "https://example.test")


def test_inventory_does_not_execute(monkeypatch):
    monkeypatch.setattr(ext.shutil, "which", lambda name: "/bin/ffuf" if name == "ffuf" else None)
    assert ext.installed_tools()["ffuf"]
    assert not ext.installed_tools()["gobuster"]
