import json
from datetime import datetime, timedelta, timezone

from recongraph import report
from recongraph.explain import explain_path
from recongraph.projects import summary
from recongraph.timeline import events, parse_date

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)


def node(id_, type_, value, **props):
    return {"data": {"id": id_, "type": type_, "value": value, "props": props}}


def edge(s, t, label):
    return {"data": {"id": f"{s}>{t}", "source": s, "target": t, "label": label}}


def graph(nodes, edges=(), **extra):
    return {"app": "ReconGraph", "elements": {"nodes": list(nodes), "edges": list(edges)}, **extra}


# ---------------------------------------------------------------- timeline
def test_parse_date_formats():
    assert parse_date("2024-03-01T10:00:00Z").year == 2024
    assert parse_date("Jan  5 12:00:00 2027 GMT") == datetime(2027, 1, 5, 12, tzinfo=timezone.utc)
    assert parse_date("2025-06-30").tzinfo is not None
    for bad in ("", None, "soon", 12345, "0001-01-01"):
        assert parse_date(bad) is None


def test_timeline_dates_from_transforms_sorted_and_flagged():
    g = graph([
        node("Domain:a.test", "Domain", "a.test", registration="2010-05-01T00:00:00Z", expiration="2026-12-20T00:00:00Z"),
        node("Certificate:c", "Certificate", "a.test (1234)", not_before="Jan  1 00:00:00 2026 GMT",
             not_after="Dec  1 00:00:00 2026 GMT"),
    ])
    ev = events(g, now=NOW)
    assert [e["kind"] for e in ev] == ["domain", "certificate", "certificate", "domain"]
    assert ev[0]["text"] == "a.test was registered"
    cert_exp = next(e for e in ev if e["text"].startswith("Certificate") and "expires" in e["text"])
    assert cert_exp["expired"] and not cert_exp["soon"]
    dom_exp = ev[-1]
    assert dom_exp["soon"] and not dom_exp["expired"] and dom_exp["upcoming"]


def test_timeline_collapses_one_transform_run_and_skips_false_positives():
    at = "2026-12-10T09:00:00+00:00"
    subs = [node(f"Domain:s{i}.a.test", "Domain", f"s{i}.a.test", found_by="To subdomains on a.test", found_at=at)
            for i in range(50)]
    fp = node("Domain:fp.test", "Domain", "fp.test", registration="2001-01-01", tags=["false positive"])
    ev = events(graph(subs + [fp]), now=NOW)
    assert len(ev) == 1
    assert ev[0]["text"] == "50 entities found by To subdomains on a.test" and len(ev[0]["ids"]) == 50


def test_timeline_includes_entities_inside_groups():
    member = {"node": node("Domain:x.test", "Domain", "x.test", registration="2020-01-01"), "edges": []}
    grp = {"data": {"id": "group:1", "group": True, "type": "Domain", "members": [member], "count": 1}}
    assert [e["value"] for e in events(graph([grp]), now=NOW)] == ["x.test"]


# ---------------------------------------------------------------- projects
def test_project_summary(tmp_path):
    g = graph([node("Domain:a.test", "Domain", "a.test"), node("IP:1.2.3.4", "IP", "1.2.3.4", vulns=["CVE-1"]),
               node("Domain:b.test", "Domain", "b.test")],
              [edge("Domain:a.test", "IP:1.2.3.4", "A")], notes="Scope agreed with\n  the client.")
    f = tmp_path / "case.rgraph.json"
    f.write_text(json.dumps(g))
    s = summary(f)
    assert (s["entities"], s["links"], s["flagged"]) == (3, 1, 1)
    assert s["targets"] == ["a.test", "b.test"] and s["notes"] == "Scope agreed with the client."
    assert s["name"] == "case.rgraph.json" and s["modified"] and not s["error"]


def test_project_summary_bad_files(tmp_path):
    bad = tmp_path / "x.json"
    bad.write_text("{not json")
    assert summary(bad)["error"]
    assert summary(tmp_path / "missing.json")["error"]
    weird = tmp_path / "w.json"
    weird.write_text("[1, 2]")
    assert summary(weird)["error"]


# ---------------------------------------------------------------- path explanations
def test_explain_path_shared_ip():
    a, ip, b = ({"id": "a", "type": "Domain", "value": "a.test"}, {"id": "ip", "type": "IP", "value": "1.2.3.4"},
                {"id": "b", "type": "Domain", "value": "b.test"})
    r = explain_path([a, ip, b], [{"label": "A", "source": "a", "target": "ip"},
                                  {"label": "A", "source": "b", "target": "ip"}])
    assert "share the same server (IP address): 1.2.3.4" in r["summary"]
    assert r["steps"][1] == "b.test points to the IPv4 address 1.2.3.4 — that's where it runs."


def test_explain_path_longer_and_direct():
    ns = [{"id": str(i), "type": "Domain", "value": f"n{i}"} for i in range(4)]
    es = [{"label": "CNAME", "source": str(i), "target": str(i + 1)} for i in range(3)]
    assert explain_path(ns, es)["summary"] == "n0 connects to n3 in 3 steps, via n1, n2."
    assert explain_path(ns[:2], es[:1])["summary"] == "n0 and n1 are directly linked."


# ---------------------------------------------------------------- report
def test_report_has_case_notes_escaped_and_key_dates():
    g = graph([node("Domain:a.test", "Domain", "a.test", expiration="2000-01-01")], notes="<script>x</script>\nline 2")
    html = report.build(g)
    assert "<h2>Case notes</h2>" in html and "&lt;script&gt;x&lt;/script&gt;" in html and "<script>x" not in html
    assert "<h2>Key dates</h2>" in html and "already expired" in html


def test_cli_and_monitor_keep_case_notes(tmp_path):
    from recongraph.engine import Graph
    f = tmp_path / "p.json"
    f.write_text(json.dumps(graph([node("Domain:a.test", "Domain", "a.test")], notes="keep me")))
    g = Graph.load(str(f))
    g.add("Domain", "b.test")
    g.save(tmp_path / "out.json")
    assert json.loads((tmp_path / "out.json").read_text())["notes"] == "keep me"


def test_timeline_groups_imports_and_runs_across_minute_boundaries():
    t0 = datetime(2026, 12, 11, 9, 59, 59, tzinfo=timezone.utc)
    imp = [node(f"Domain:d{i}", "Domain", f"d{i}.test", found_by="imported list",
                found_at=(t0 + timedelta(milliseconds=i)).isoformat()) for i in range(500)]
    run = [node(f"Domain:s{i}", "Domain", f"s{i}.a.test", found_by="To subdomains on a.test",
                found_at=(t0 + timedelta(milliseconds=10 * i)).isoformat()) for i in range(200)]
    later = [node("Domain:late", "Domain", "late.test", found_by="imported list",
                  found_at=(t0 + timedelta(hours=3)).isoformat())]
    texts = sorted(e["text"] for e in events(graph(imp + run + later), now=NOW))
    assert texts == ["200 entities found by To subdomains on a.test", "500 entities imported from a list",
                     "late.test imported from a list"]


def test_parse_date_iso_variants_any_python():
    # browsers send milliseconds, RDAP servers vary; Python 3.10's fromisoformat rejects most of these on its own
    for s, want in [("2026-12-11T09:00:00.123Z", datetime(2026, 12, 11, 9, 0, 0, 123000, tzinfo=timezone.utc)),
                    ("2024-01-01T00:00:00.0Z", datetime(2024, 1, 1, tzinfo=timezone.utc)),
                    ("2024-01-01T10:30Z", datetime(2024, 1, 1, 10, 30, tzinfo=timezone.utc)),
                    ("2024-01-01T05:00:00-0500", datetime(2024, 1, 1, 10, tzinfo=timezone.utc))]:
        assert parse_date(s) == want, s
