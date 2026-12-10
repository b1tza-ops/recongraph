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


def test_cli_import_roundtrip(tmp_path, monkeypatch):
    from recongraph.cli import main
    from recongraph.engine import Graph

    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    source = tmp_path / "input.json"
    output = tmp_path / "graph.json"
    source.write_text(json.dumps({"results": [
        {"url": "https://example.test/docs", "status": 200},
    ]}))
    main(["external", "import-ffuf", str(source), "--target",
          "https://example.test", "-o", str(output)])
    graph = Graph.load(output)
    assert "URL:https://example.test/docs" in graph.nodes
    assert len(graph.edges) == 1


def test_cli_inventory(monkeypatch, capsys):
    from recongraph.cli import main

    monkeypatch.setattr(ext.shutil, "which", lambda name: None)
    main(["external", "inventory"])
    assert json.loads(capsys.readouterr().out)["ffuf"] is False


def test_duplicates_and_import_timestamp(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    source = tmp_path / "report.json"
    source.write_text(json.dumps({"results": [
        {"url": "https://example.test/docs", "status": 200},
        {"url": "https://example.test/docs", "status": 200},
        {"url": "https://example.test/", "status": 200},
    ]}))
    result = ext.import_ffuf(source, "https://example.test")
    summary = result.props["external_import"]
    assert summary["accepted"] == 1
    assert summary["duplicates"] == 2
    assert summary["imported_at"].endswith("+00:00")


def test_invalid_port_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    with pytest.raises(ValueError):
        ext.import_ffuf(tmp_path / "report.json", "https://example.test:0")


def test_gobuster_report(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    source = tmp_path / "report.txt"
    source.write_text("/docs (Status: 200) [Size: 40]\n/docs (Status: 200)\n//other.test/path (Status: 200)\ninvalid\n")
    result = ext.import_report("gobuster", source, "https://example.test")
    assert len(result.children) == 1
    assert result.children[0][0].props["external_source"] == "gobuster"
    assert result.props["external_import"]["duplicates"] == 1
    assert result.props["external_import"]["skipped"] == 2


def test_unknown_adapter(tmp_path):
    with pytest.raises(ValueError, match="Unsupported report format"):
        ext.import_report("unknown", tmp_path / "report", "https://example.test")
