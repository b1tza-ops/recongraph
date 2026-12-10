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


def test_cli_import_roundtrip(tmp_path, monkeypatch, capsys):
    from recongraph.cli import main
    from recongraph.engine import Graph
    from recongraph import import_history

    monkeypatch.setattr(import_history, "HISTORY_PATH", tmp_path / "history.sqlite3")
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    source = tmp_path / "input.json"
    output = tmp_path / "graph.json"
    source.write_text(json.dumps({"results": [
        {"url": "https://example.test/docs", "status": 200},
    ]}))
    main(["external", "import-ffuf", str(source), "--target",
          "https://example.test", "-o", str(output), "--progress"])
    assert "Validating observations (1/1)" in capsys.readouterr().err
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


@pytest.mark.parametrize("tool", ["ffuf", "gobuster"])
def test_replay_lab_isolated_from_scope_and_history(tool, tmp_path, monkeypatch):
    from recongraph import import_history
    from recongraph.cli import main
    from recongraph.engine import Graph

    monkeypatch.setenv("RECONGRAPH_SCOPE", "unrelated.test")
    history = tmp_path / "history.sqlite3"
    monkeypatch.setattr(import_history, "HISTORY_PATH", history)
    output = tmp_path / "lab.json"
    main(["external", "replay-lab", tool, "-o", str(output)])
    graph = Graph.load(output)
    assert set(graph.nodes) == {f"URL:{ext.LAB_TARGET}{path}" for path in ("", "/docs", "/admin")}
    assert graph.nodes[f"URL:{ext.LAB_TARGET}/admin"]["props"]["verification"] == "unverified"
    assert len(graph.edges) == 2
    assert not history.exists()


def test_inventory_report_support_is_independent_of_binary(monkeypatch):
    monkeypatch.setattr(ext.shutil, "which", lambda name: "/bin/nmap" if name == "nmap" else None)
    tools = {row["name"]: row for row in ext.tool_inventory()}
    assert tools["ffuf"] == {"name": "ffuf", "installed": False, "report_format": "FFUF JSON"}
    assert tools["nmap"] == {"name": "nmap", "installed": True, "report_format": None}


def test_import_progress_and_cancellation(tmp_path, monkeypatch):
    from concurrent.futures import CancelledError
    from threading import Event

    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    path = tmp_path / "report.txt"
    path.write_text("".join(f"/{i} (Status: 200)\n" for i in range(300)), encoding="utf-8")
    events = []
    cancelled = Event()

    def progress(stage, done, total):
        events.append((stage, done, total))
        if done == 128:
            cancelled.set()

    with pytest.raises(CancelledError):
        ext.import_report("gobuster", path, "https://example.test", progress=progress, cancelled=cancelled.is_set)
    assert events == [
        ("Reading report", 0, 0), ("Parsing report", 0, 0),
        ("Validating observations", 0, 300), ("Validating observations", 128, 300),
    ]
    result = ext.import_report("gobuster", path, "https://example.test",
                               progress=lambda *args: events.append(args))
    assert len(result.children) == 300
    assert events[-1] == ("Validating observations", 300, 300)


def test_report_limits_and_malformed_rows(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    path = tmp_path / "report.txt"
    path.write_text("//[bad/path (Status: 200)\n/docs? (Status: 200)\n/okay (Status: 200)\n")
    result = ext.import_gobuster(path, "https://example.test")
    assert result.props["external_import"]["skipped"] == 2
    assert result.children[0][0].value == "https://example.test/okay"
    monkeypatch.setattr(ext, "MAX_RESULTS", 2)
    with pytest.raises(ValueError, match="result limit"):
        ext.import_gobuster(path, "https://example.test")
    monkeypatch.setattr(ext, "MAX_REPORT_BYTES", 10)
    with pytest.raises(ValueError, match="size limit"):
        ext.import_gobuster(path, "https://example.test")


def test_rejects_nonregular_report_without_waiting(tmp_path, monkeypatch):
    import os

    if not hasattr(os, "mkfifo"):
        pytest.skip("named pipes are unavailable")
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    path = tmp_path / "report"
    os.mkfifo(path)
    with pytest.raises(ValueError, match="regular report file"):
        ext.import_ffuf(path, "https://example.test")


def test_ffuf_bad_unicode_rows_do_not_break_exports(tmp_path, monkeypatch):
    from recongraph import import_history
    from recongraph.cli import main

    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    monkeypatch.setattr(import_history, "HISTORY_PATH", tmp_path / "history.sqlite3")
    source = tmp_path / "input.json"
    source.write_text(json.dumps({"results": [
        {"url": "https://example.test/bad\ud800", "status": 200},
        {"url": "https://example.test/raw\xa0space", "status": 200},
        {"url": "https://example.test/café", "status": 200},
    ]}), encoding="utf-8")
    html, csv = tmp_path / "report.html", tmp_path / "report.csv"
    main(["external", "import-ffuf", str(source), "--target", "https://example.test",
          "-o", str(tmp_path / "graph.json"), "--report", str(html), "--csv", str(csv)])
    assert all("café" in output.read_text(encoding="utf-8") for output in (html, csv))
    assert import_history.recent()[0]["accepted"] == 1
    assert import_history.recent()[0]["skipped"] == 2


@pytest.mark.parametrize(("scope", "target", "equivalent", "invalid"), [
    ("example.test", "https://example.test.", "https://example.test/docs", "https://example.test:/bad"),
    ("::1", "http://[::1]", "http://[0:0:0:0:0:0:0:1]/docs", "http://[::1]unexpected/bad"),
])
def test_origin_and_scope_handle_equivalent_authorities(scope, target, equivalent, invalid, tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", scope)
    report = tmp_path / "input.json"
    report.write_text(json.dumps({"results": [
        {"url": equivalent, "status": 200}, {"url": invalid, "status": 200},
    ]}), encoding="utf-8")
    result = ext.import_ffuf(report, target)
    assert len(result.children) == 1
    assert result.children[0][0].value.endswith("/docs")
    assert result.props["external_import"]["skipped"] == 1


def test_gobuster_keeps_observed_path_and_skips_authority_references(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "example.test")
    report = tmp_path / "input.txt"
    report.write_text("/docs/../archive (Status: 301)\n//example.test/docs (Status: 200)\n", encoding="utf-8")
    result = ext.import_gobuster(report, "https://example.test")
    assert [entity.value for entity, _ in result.children] == ["https://example.test/docs/../archive"]
    assert result.props["external_import"]["skipped"] == 1


GOBUSTER_V3 = """\
===============================================================
Gobuster v3.6
===============================================================
[+] Url:                     http://shop.test
===============================================================
/index.php            (Status: 200) [Size: 10918]
/admin                (Status: 301) [Size: 312] [--> http://shop.test/admin/]
/images               (Status: 301) [Size: 313] [--> http://shop.test/images/]
/.htaccess            (Status: 403) [Size: 277]
/login                (Status: 302) [Size: 0] [--> /login/]
===============================================================
Finished
===============================================================
"""


def test_gobuster_v3_redirect_lines_are_imported(tmp_path, monkeypatch):
    """Regression: lines ending in '[--> target]' (every 301/302) used to be dropped."""
    monkeypatch.setenv("RECONGRAPH_SCOPE", "shop.test")
    report = tmp_path / "gobuster.txt"
    report.write_text(GOBUSTER_V3, encoding="utf-8")
    result = ext.import_gobuster(report, "http://shop.test")
    found = {e.value: e.props for e, _ in result.children}
    assert set(found) == {"http://shop.test/index.php", "http://shop.test/admin", "http://shop.test/images",
                          "http://shop.test/.htaccess", "http://shop.test/login"}
    assert found["http://shop.test/admin"]["http_status"] == 301
    assert found["http://shop.test/admin"]["redirect"] == "http://shop.test/admin/"
    assert found["http://shop.test/login"]["redirect"] == "/login/"
    assert found["http://shop.test/index.php"]["response_size"] == 10918
    assert "redirect" not in found["http://shop.test/index.php"]


def test_gobuster_expanded_mode_full_urls(tmp_path, monkeypatch):
    """gobuster -e prints full URLs; same-origin ones import, other origins are still skipped."""
    monkeypatch.setenv("RECONGRAPH_SCOPE", "shop.test")
    report = tmp_path / "expanded.txt"
    report.write_text("http://shop.test/docs (Status: 200) [Size: 40]\n"
                      "http://shop.test/old (Status: 301) [Size: 1] [--> http://shop.test/old/]\n"
                      "http://evil.test/docs (Status: 200) [Size: 40]\n"
                      "https://shop.test/tls (Status: 200) [Size: 40]\n", encoding="utf-8")
    result = ext.import_gobuster(report, "http://shop.test")
    assert sorted(e.value for e, _ in result.children) == ["http://shop.test/docs", "http://shop.test/old"]
    assert result.props["external_import"]["skipped"] == 2


def test_ffuf_keeps_size_redirect_and_content_type(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "shop.test")
    report = tmp_path / "ffuf.json"
    report.write_text(json.dumps({"results": [
        {"input": {"FUZZ": "admin"}, "url": "http://shop.test/admin", "status": 301, "length": 312, "words": 20,
         "lines": 10, "content-type": "text/html; charset=iso-8859-1", "redirectlocation": "http://shop.test/admin/"},
        {"url": "http://shop.test/api", "status": 200, "length": 57, "content-type": "application/json",
         "redirectlocation": ""},
        {"url": "http://shop.test/bad", "status": 200, "length": -5, "content-type": "x\x1b[31m" * 10,
         "redirectlocation": "http://shop.test/\n" + "a" * 5000}]}), encoding="utf-8")
    found = {e.value: e.props for e, _ in ext.import_ffuf(report, "http://shop.test").children}
    assert found["http://shop.test/admin"]["redirect"] == "http://shop.test/admin/"
    assert found["http://shop.test/admin"]["response_size"] == 312
    assert found["http://shop.test/api"]["content_type"] == "application/json"
    assert "redirect" not in found["http://shop.test/api"]  # empty redirect isn't stored
    bad = found["http://shop.test/bad"]  # hostile extras are dropped, the observation itself is kept
    assert not {"response_size", "redirect", "content_type"} & set(bad)


def test_gobuster_redirect_to_ipv6_target(tmp_path, monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "shop.test")
    report = tmp_path / "v6.txt"
    report.write_text("/x (Status: 302) [Size: 0] [--> http://[2001:db8::1]/x/]\n", encoding="utf-8")
    [(entity, _)] = ext.import_gobuster(report, "http://shop.test").children
    assert entity.props["redirect"] == "http://[2001:db8::1]/x/"
