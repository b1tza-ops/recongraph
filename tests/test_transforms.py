"""Offline tests for parsers and the registry (no network needed)."""
from pathlib import Path

import pytest

from recongraph import cache, plugins
from recongraph import config, report
from recongraph import transforms  # noqa: F401
from recongraph.engine import Engine, Graph, diff, is_flagged
from recongraph.model import Entity, REGISTRY, TransformResult, run_transform, transforms_for
from recongraph.model import OutOfScope
from recongraph.transforms import active as act
from recongraph.transforms.domain import parse_crtsh
from recongraph.transforms.extra import parse_cert, parse_wayback
from recongraph.transforms.ip import parse_internetdb, parse_ipwho
from recongraph.transforms.keyed import parse_shodan_host
from recongraph.transforms.lookalike import split_domain, variants
from recongraph.transforms.more import parse_robots, parse_security_txt, rdap_to_cidrs
from recongraph.transforms.security import analyse_email, assess_takeover
from recongraph.transforms.sources import parse_otx_pdns, parse_urlscan
from recongraph.transforms.web import detect_tech, extract_domains, extract_emails
from recongraph.transforms.whois import parse_rdap


def test_registry_covers_types():
    for t in ("Domain", "IP", "URL", "Email"):
        assert transforms_for(t), t
    assert ("Domain", "To WHOIS (RDAP)") in REGISTRY and ("IP", "To WHOIS (RDAP)") in REGISTRY


def test_dedupe_and_ids():
    r = TransformResult()
    r.add("Domain", "A.example.com", "x")
    r.add("Domain", "a.example.com", "x")
    r.add("Domain", "", "x")
    assert len(r.children) == 1 and r.children[0][0].id == "Domain:a.example.com"


def test_crtsh():
    rows = [{"name_value": "*.example.com\nwww.example.com"}, {"name_value": "api.example.com"},
            {"name_value": "example.com"}, {"name_value": "evil.com"}]
    assert parse_crtsh(rows, "example.com") == ["api.example.com", "www.example.com"]


def test_rdap():
    data = {"events": [{"eventAction": "registration", "eventDate": "1995-08-14"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "RESERVED-IANA"]]]},
                         {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]]}],
            "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}]}
    r = TransformResult()
    parse_rdap(data, r)
    types = {(e.type, e.value) for e, _ in r.children}
    assert ("Registrar", "RESERVED-IANA") in types and ("Domain", "a.iana-servers.net") in types
    assert not any("REDACTED" in e.value for e, _ in r.children)
    assert r.props["registration"] == "1995-08-14"


def test_ipwho_and_internetdb():
    r = TransformResult()
    parse_ipwho({"success": True, "city": "London", "country": "United Kingdom",
                 "connection": {"asn": 13335, "org": "Cloudflare"}}, r)
    assert {e.type for e, _ in r.children} == {"ASN", "Organization", "Location"}
    r = TransformResult()
    parse_internetdb({"ip": "1.1.1.1", "ports": [53, 443], "hostnames": ["one.one.one.one"],
                      "cpes": ["cpe:/a:cloudflare"], "vulns": ["CVE-2020-1"]}, r)
    assert len([e for e, _ in r.children if e.type == "Port"]) == 2
    assert r.props["vulns"] == ["CVE-2020-1"]


def test_web_parsing():
    html = ('<html><head><title>Hi</title><meta name="generator" content="WordPress 6.4">'
            '<script src="https://www.googletagmanager.com/gtm.js"></script></head>'
            '<body><a href="/about">x</a><a href="https://twitter.com/x">t</a>'
            '<a href="mailto:info@shop.co.uk">mail</a> logo@2x.png sales@shop.co.uk'
            '<link href="/wp-content/style.css"></body></html>')
    tech = detect_tech({"server": "nginx", "cf-ray": "abc"}, html)
    assert {"nginx", "Cloudflare", "WordPress", "Google Tag Manager", "WordPress 6.4"} <= set(tech)
    assert extract_domains(html, "https://shop.co.uk/") == ["www.googletagmanager.com", "twitter.com"]
    assert extract_emails(html) == ["info@shop.co.uk", "sales@shop.co.uk"]


def test_simple_transforms():
    r = run_transform("To domain", Entity("Email", "me@Example.com"))
    assert r.children[0][0].value == "example.com"
    r = run_transform("To website", Entity("Domain", "example.com"))
    assert r.children[0][0].value == "https://example.com"


# ---------- v0.2 ----------


def test_wayback():
    rows = [["original"], ["http://example.com/"], ["https://dev.example.com/login"],
            ["https://example.com/search?q=1"], ["https://example.com/backup.zip"], ["https://evil.com/x"]]
    hosts, urls, total = parse_wayback(rows, "example.com")
    assert hosts == ["dev.example.com"] and total == 5
    assert "https://example.com/backup.zip" in urls and "http://example.com/" not in urls


def test_cert():
    cert = {"subject": ((("commonName", "example.com"),),), "issuer": ((("organizationName", "DigiCert"),),),
            "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.net")), "notAfter": "Jan 1 2027",
            "serialNumber": "ABCDEF0123456789"}
    r = TransformResult()
    parse_cert(cert, r, "example.com")
    vals = {(e.type, e.value) for e, _ in r.children}
    assert ("Domain", "example.net") in vals and any(t == "Certificate" for t, _ in vals)


def test_shodan():
    r = TransformResult()
    parse_shodan_host({"ip_str": "1.2.3.4", "data": [{"port": 22, "product": "OpenSSH", "version": "8.9"}],
                       "hostnames": ["a.example.com"], "org": "Acme", "vulns": ["CVE-2"]}, r)
    vals = {(e.type, e.value) for e, _ in r.children}
    assert ("Technology", "OpenSSH 8.9") in vals and ("Port", "1.2.3.4:22") in vals
    assert r.props["vulns"] == ["CVE-2"]


def test_config_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "c.json")
    assert not config.has_key("shodan")
    config.save({"shodan": " abc ", "junk": "x"})
    assert config.key("shodan") == "abc" and "junk" not in config.load()


def test_keyed_transform_without_key(tmp_path, monkeypatch):
    import pytest
    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "none.json")
    with pytest.raises(RuntimeError, match="Settings"):
        run_transform("Shodan: host details", Entity("IP", "1.2.3.4"))


def test_report():
    g = {"elements": {"nodes": [
        {"data": {"id": "Domain:a.com", "type": "Domain", "value": "a.com", "props": {"txt": [], "notes": "<b>x</b>"}}},
        {"data": {"id": "IP:1.1.1.1", "type": "IP", "value": "1.1.1.1", "props": {"vulns": ["CVE-1"]}}}],
        "edges": [{"data": {"source": "Domain:a.com", "target": "IP:1.1.1.1", "label": "A"}}]}}
    html = report.build(g)
    assert "CVE-1" in html and "No DMARC" in html and "&lt;b&gt;" in html and "<b>x</b>" not in html


def test_nxdomain_message(monkeypatch):
    import dns.resolver
    import pytest
    from recongraph.transforms import domain as d
    def boom(*a, **k): raise dns.resolver.NXDOMAIN()
    monkeypatch.setattr(d._resolver, "resolve", boom)
    with pytest.raises(RuntimeError, match="does not exist"):
        run_transform("To IP addresses", Entity("Domain", "urbancodestuidos.com"))


# ---------- v0.3 ----------


def test_email_analysis():
    info, issues = analyse_email(["v=spf1 include:_spf.google.com -all"],
                                 ["v=DMARC1; p=reject; rua=mailto:d@x.com"], True, ["google"], True)
    assert issues == [] and info["dmarc_policy"] == "reject"
    _, issues = analyse_email([], [], True, [], False)
    assert any("No SPF" in i for i in issues) and any("No DMARC" in i for i in issues)
    _, issues = analyse_email(["v=spf1 a", "v=spf1 mx -all"], ["v=DMARC1; p=quarantine; pct=50"], True, [], False)
    assert any("Multiple SPF" in i for i in issues) and any("50%" in i for i in issues)
    _, issues = analyse_email(["v=spf1 ip4:1.2.3.4 ?all"], ["v=DMARC1; p=none"], False, [], False)
    assert any("neutral" in i for i in issues) and any("p=none" in i for i in issues)


def test_takeover_rules():
    assert assess_takeover([], False, None) is None
    assert "possible takeover" in assess_takeover(["x.herokuapp.com"], True, "No such app")
    assert assess_takeover(["x.herokuapp.com"], True, "Welcome!") is None
    assert "dangling" in assess_takeover(["x.trafficmanager.net"], False, None)
    assert "dangling" in assess_takeover(["old-vendor.example"], False, None)


def test_csv_export():
    from recongraph.csvexport import graph_to_csv
    g = {"elements": {"nodes": [
        {"data": {"id": "Domain:a.com", "type": "Domain", "value": "a.com", "props": {"notes": "hi, there"}}},
        {"data": {"id": "Domain:s.a.com", "type": "Domain", "value": "s.a.com", "props": {"takeover_risk": "dangling"}}}],
        "edges": [{"data": {"source": "Domain:a.com", "target": "Domain:s.a.com", "label": "subdomain"}}]}}
    import csv
    import io
    rows = list(csv.DictReader(io.StringIO(graph_to_csv(g))))
    assert rows[0]["value"] == "a.com" and rows[0]["notes"] == "hi, there"
    assert "dangling" in rows[1]["flags"] and "subdomain:s.a.com" in rows[0]["links"]
    # tags get their own column; a false positive isn't reported as a flag
    g["elements"]["nodes"][1]["data"]["props"]["tags"] = ["false positive", "reviewed"]
    row = list(csv.DictReader(io.StringIO(graph_to_csv(g))))[1]
    assert row["tags"] == "false positive, reviewed" and row["flags"] == "" and '"tags"' not in row["properties"]


# ---------- v0.4 ----------


def test_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(cache, "CACHE_PATH", tmp_path / "c.sqlite")
    monkeypatch.setattr(cache, "_conn", None)
    assert cache.get("Domain", "A.com", "x") is None
    cache.put("Domain", "a.com", "x", {"props": {"k": 1}, "children": []})
    data, ts = cache.get("Domain", "A.COM ", "x")
    assert data["props"]["k"] == 1
    assert cache.get("Domain", "a.com", "x", ttl=0) is None
    assert cache.clear() == 1


def test_robots_and_security_txt():
    paths, maps = parse_robots("User-agent: *\nDisallow: /admin/ # secret\nDisallow: /\nAllow: /api/v1\n"
                               "Disallow: /*.pdf\nSitemap: https://x.com/s.xml", "https://x.com/")
    assert paths == ["https://x.com/admin/", "https://x.com/api/v1"] and maps == ["https://x.com/s.xml"]
    info = parse_security_txt("Contact: mailto:sec@x.com\nContact: https://x.com/report\nExpires: 2027-01-01")
    assert len(info["contact"]) == 2 and info["expires"] == ["2027-01-01"]


def test_rdap_cidrs():
    assert rdap_to_cidrs({"cidr0_cidrs": [{"v4prefix": "1.1.1.0", "length": 24}]}) == ["1.1.1.0/24"]
    assert rdap_to_cidrs({"startAddress": "10.0.0.0", "endAddress": "10.0.1.255"}) == ["10.0.0.0/23"]
    assert rdap_to_cidrs({}) == []


def test_plugins(tmp_path, monkeypatch):
    monkeypatch.setattr(plugins, "PLUGIN_DIR", tmp_path)
    (tmp_path / "good.py").write_text(
        "from recongraph.model import transform, TransformResult\n"
        "@transform('Plugin test', 'Email', 'x')\n"
        "def f(e):\n    r = TransformResult(); r.add('Domain', 'p.com', 'plug'); return r\n")
    (tmp_path / "bad.py").write_text("raise ValueError('boom')\n")
    (tmp_path / "_off.py").write_text("raise SystemExit\n")
    res = dict(plugins.load_plugins())
    assert res["good.py"] == "ok" and "boom" in res["bad.py"] and "_off.py" not in res
    assert run_transform("Plugin test", Entity("Email", "a@b.com")).children[0][0].value == "p.com"


# ---------- v0.5 ----------


def test_otx_and_urlscan():
    r = TransformResult()
    parse_otx_pdns({"passive_dns": [
        {"hostname": "a.com", "address": "1.1.1.1", "record_type": "A"},
        {"hostname": "dev.a.com", "address": "2.2.2.2", "record_type": "A"},
        {"hostname": "x.a.com", "address": "NXDOMAIN", "record_type": "A"}]}, r, "a.com", "IP")
    vals = {(e.type, e.value) for e, _ in r.children}
    assert {("IP", "1.1.1.1"), ("IP", "2.2.2.2"), ("Domain", "dev.a.com"), ("Domain", "x.a.com")} <= vals
    assert ("IP", "NXDOMAIN") not in vals
    r = TransformResult()
    parse_urlscan({"total": 1, "results": [{"page": {"domain": "cdn.a.com", "ip": "3.3.3.3", "asn": "AS1",
                    "server": "nginx", "url": "https://cdn.a.com/x"}, "task": {"time": "t"}}]}, r, "a.com")
    vals = {(e.type, e.value) for e, _ in r.children}
    assert {("Domain", "cdn.a.com"), ("IP", "3.3.3.3"), ("ASN", "AS1"), ("Technology", "nginx")} <= vals


def _fake_registry(monkeypatch, extra_sub=False):
    def fake(name, typ, fn):
        monkeypatch.setattr(REGISTRY[(typ, name)], "func", fn)

    def mk(*items, **props):
        def f(e):
            r = TransformResult()
            for i in items:
                r.add(*i)
            r.props.update(props)
            return r
        return f
    for t in ("To mail servers (MX)", "To name servers (NS)", "To TXT / SPF records", "To WHOIS (RDAP)",
              "To TLS certificate"):
        fake(t, "Domain", mk())
    subs = [("Domain", "www.a.test", "subdomain")] + ([("Domain", "new.a.test", "subdomain")] if extra_sub else [])
    fake("To subdomains (cert logs)", "Domain", mk(*subs))
    fake("To IP addresses", "Domain", mk(("IP", "10.0.0.1", "A")))
    fake("To ASN & location", "IP", mk(("ASN", "AS64500", "announced by")))
    fake("Check email security", "Domain", mk(email_grade="good", email_issues=[]))
    fake("Check subdomain takeover", "Domain",
         lambda e: mk(takeover_risk="dangling")(e) if e.value == "new.a.test" else mk()(e))


def test_engine_footprint_and_security(monkeypatch, tmp_path):
    monkeypatch.setattr(cache, "CACHE_PATH", tmp_path / "c.sqlite")
    monkeypatch.setattr(cache, "_conn", None)
    _fake_registry(monkeypatch)
    e = Engine(use_cache=False)
    nid = e.g.add("Domain", "a.test")
    from recongraph.engine import MACHINE_SPECS
    e.run_spec(MACHINE_SPECS["footprint"], nid)
    e.run_spec(MACHINE_SPECS["security"], nid)
    ids = set(e.g.nodes)
    assert {"Domain:a.test", "Domain:www.a.test", "IP:10.0.0.1", "ASN:as64500"} <= ids
    assert e.g.nodes[nid]["props"]["email_grade"] == "good" and not e.errors
    # round-trip through the app's JSON format
    e.g.save(tmp_path / "g.json")
    g2 = Graph.load(tmp_path / "g.json")
    assert set(g2.nodes) == ids and len(g2.edges) == len(e.g.edges)


def test_diff_and_flags():
    a, b = Graph(), Graph()
    a.add("Domain", "x.test")
    a.add("Domain", "old.test")
    b.add("Domain", "x.test", {"takeover_risk": "dangling"})
    b.add("IP", "1.2.3.4")
    d = diff(a, b)
    assert [n["value"] for n in d["added"]] == ["1.2.3.4"] and [n["value"] for n in d["gone"]] == ["old.test"]
    assert [n["value"] for n in d["newly_flagged"]] == ["x.test"]
    assert is_flagged({"axfr_vulnerable": True}) and not is_flagged({"email_grade": "weak"})


def test_cli_scan_and_monitor(monkeypatch, tmp_path, capsys):
    from recongraph import cli
    monkeypatch.setattr(cache, "CACHE_PATH", tmp_path / "c.sqlite")
    monkeypatch.setattr(cache, "_conn", None)
    _fake_registry(monkeypatch)
    out, rep, csvf = tmp_path / "s.json", tmp_path / "r.html", tmp_path / "e.csv"
    cli.main(["scan", "A.test", "-m", "footprint", "-o", str(out), "--report", str(rep), "--csv", str(csvf), "-q"])
    assert out.exists() and "a.test" in rep.read_text() and csvf.read_text().startswith("type,value")
    state = tmp_path / "state.json"
    cli.main(["monitor", "a.test", "--state", str(state), "-q"])
    assert "baseline" in capsys.readouterr().out
    _fake_registry(monkeypatch, extra_sub=True)  # a new subdomain appears, with a takeover risk
    with pytest.raises(SystemExit) as ex:
        cli.main(["monitor", "a.test", "--state", str(state), "--fail-on-change", "-q"])
    assert ex.value.code == 3
    o = capsys.readouterr().out
    assert "new.a.test" in o and "newly flagged" in o and (tmp_path / "state.prev.json").exists()
    cli.main(["diff", str(tmp_path / "state.prev.json"), str(state)])
    assert "new.a.test" in capsys.readouterr().out


def test_cli_guess_type():
    from recongraph.cli import guess_type
    assert [guess_type(x) for x in ["1.2.3.4", "10.0.0.0/8", "https://a.com", "a@b.com", "AS15169", "a.com", "::1"]] == \
        ["IP", "Netblock", "URL", "Email", "ASN", "Domain", "IP"]


# ---------- v0.6 ----------


def test_scope_matching():
    E = ["acme.com", "10.0.0.0/24", "1.2.3.4"]
    assert config.in_scope("Domain", "www.acme.com", E) and not config.in_scope("Domain", "acme.com.evil.net", E)
    assert config.in_scope("URL", "https://Dev.Acme.com/x", E) and config.in_scope("Port", "1.2.3.4:22", E)
    assert config.in_scope("IP", "10.0.0.9", E) and not config.in_scope("IP", "10.0.1.9", E)
    assert config.in_scope("Netblock", "10.0.0.128/25", E) and not config.in_scope("Netblock", "10.0.0.0/16", E)


def test_active_transforms_respect_scope(monkeypatch):
    monkeypatch.setenv("RECONGRAPH_SCOPE", "acme.test")
    monkeypatch.setattr(REGISTRY[("IP", "Scan ports (TCP, top 75) ⚡")], "func", lambda e: TransformResult())
    with pytest.raises(OutOfScope):
        run_transform("Scan ports (TCP, top 75) ⚡", Entity("IP", "8.8.8.8"))
    monkeypatch.setenv("RECONGRAPH_SCOPE", "8.8.8.0/24")
    run_transform("Scan ports (TCP, top 75) ⚡", Entity("IP", "8.8.8.8"))  # allowed
    assert all(t.active for (ty, n), t in REGISTRY.items() if "⚡" in n)


def test_lookalike_variants():
    assert split_domain("mail.barclays.co.uk") == ("barclays", "co.uk")
    v = variants("barclays.co.uk")
    assert v["barc1ays.co.uk"] == "homoglyph" and v["barclay.co.uk"] == "omission"
    assert v["barclays.com"] == "tld-swap" and v["barclays-login.co.uk"] == "affix"
    assert "barclays.co.uk" not in v and all(not d.split(".")[0].startswith("-") for d in v)


def test_lookalike_transform(monkeypatch):
    from recongraph.transforms import lookalike as lk
    reg = {"exarnple.com": {"ips": ["1.1.1.1"], "mx": ["mx.bad.net"]}, "example.net": {"ips": ["2.2.2.2"]}}
    monkeypatch.setattr(lk, "lookup", lambda d: reg.get(d))
    r = run_transform("To lookalike domains", Entity("Domain", "example.com"))
    vals = {e.value: e.props for e, _ in r.children}
    assert set(vals) == {"exarnple.com", "example.net"} and "phishing_risk" in vals["exarnple.com"]
    assert "phishing_risk" not in vals["example.net"] and r.props["lookalikes_registered"] == 2


def test_port_scan_logic(monkeypatch):
    monkeypatch.delenv("RECONGRAPH_SCOPE", raising=False)
    monkeypatch.setattr(config, "CONFIG_PATH", Path("/nonexistent/c.json"))
    fake = {22: "SSH-2.0-OpenSSH_9.6p1", 6379: "", 443: "HTTP/1.1 200 OK\r\nServer: nginx\r\n"}
    monkeypatch.setattr(act, "probe", lambda h, p, timeout=1.5: {"port": p, "banner": fake[p]} if p in fake else None)
    r = run_transform("Scan ports (TCP, top 75) ⚡", Entity("IP", "192.0.2.5"))
    vals = {(e.type, e.value): e.props for e, _ in r.children}
    assert r.props["portscan_open"] == [22, 443, 6379] and r.props["risky_ports"] == [6379]
    assert ("Technology", "OpenSSH 9.6p1") in vals and "exposure" in vals[("Port", "192.0.2.5:6379")]


def test_exposed_files_logic(monkeypatch):
    monkeypatch.delenv("RECONGRAPH_SCOPE", raising=False)
    monkeypatch.setattr(config, "CONFIG_PATH", Path("/nonexistent/c.json"))
    pages = {"https://s.test/.git/HEAD": (200, b"ref: refs/heads/main\n", "text/plain"),
             "https://s.test/.env": (200, b"<html>not found</html>", "text/html"),  # soft-404 style -> ignored
             "https://s.test/backup.zip": (200, b"PK\x03\x04....", "application/zip")}
    monkeypatch.setattr(act, "_get", lambda url: pages.get(url, (404, b"", "")))
    r = run_transform("Check exposed files ⚡", Entity("URL", "https://s.test/index.php"))
    paths = sorted(f["path"] for f in r.props["exposed_files"])
    assert paths == [".git/HEAD", "backup.zip"]
    from recongraph.engine import is_flagged
    assert is_flagged(r.props)


# ---------- v0.7 ----------
def test_machine_specs_reference_real_transforms():
    from recongraph.engine import validate_specs
    assert validate_specs() == []


def test_normalisation_merges_duplicates():
    from recongraph.model import guess_type
    same = [("URL", "https://A.com"), ("URL", "https://a.com/"), ("URL", "https://a.com:443/")]
    assert len({Entity(t, v).id for t, v in same}) == 1
    assert Entity("URL", "https://a.com/Admin").id != Entity("URL", "https://a.com/admin").id  # paths keep case
    assert Entity("IP", "2001:DB8:0:0::1").id == Entity("IP", "2001:db8::1").id
    assert Entity("Domain", "Example.com.").id == Entity("Domain", "*.example.com").id == "Domain:example.com"
    assert Entity("Netblock", "10.0.0.5/24").value == "10.0.0.0/24"
    assert Entity("ASN", "as13335").value == "AS13335"
    assert Entity("Domain", "bücher.de").value == "xn--bcher-kva.de"
    assert [guess_type(x) for x in ["[2001:db8::1]", "10.0.0.0/8", "https://a.com/x"]] == ["IP", "Netblock", "URL"]


# ---------- v0.8: GitHub leaks ----------
def test_secret_detection_and_masking():
    from recongraph.transforms.github import find_secrets
    text = ('DB_URL=postgres://admin:Sup3rS3cret!@db.acme.com/prod\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\n'
            'password = "hunter2hunter2"\npassword: changeme\napi_key: ${API_KEY}')
    found, masked = find_secrets(text)
    types = {f["type"] for f in found}
    assert {"Connection string with password", "AWS access key", "Password assignment"} <= types
    assert "Sup3rS3cret" not in masked and "AKIAIOSFODNN7EXAMPLE" not in masked and "hunter2hunter2" not in masked
    assert not any("changeme" in f["masked"] or "API_KEY" in f["masked"] for f in found)  # placeholders ignored
    assert all("raw" not in f for f in found)


def test_github_leaks_transform(monkeypatch):
    from recongraph.transforms import github as gh
    calls = []

    def fake_search(q):
        calls.append(q)
        if "password" not in q:
            return {"items": []}
        return {"items": [{"repository": {"full_name": "bob/acme-app"}, "path": "config/.env",
                           "html_url": "https://github.com/bob/acme-app/blob/main/config/.env",
                           "text_matches": [{"fragment": "MAIL_HOST=mail.acme.com\nMAIL_PASSWORD=Tr0ub4dor&3xyz"}]},
                          {"repository": {"full_name": "alice/docs"}, "path": "README.md",
                           "html_url": "https://github.com/alice/docs/blob/main/README.md",
                           "text_matches": [{"fragment": "see acme.com for the password policy"}]}]}
    r = gh.github_leaks(Entity("Domain", "acme.com"), search=fake_search)
    files = {e.value: e.props for e, lbl in r.children if e.type == "CodeFile"}
    assert len(calls) == len(gh.QUERIES) and all('"acme.com"' in q for q in calls)
    leak = files["bob/acme-app/config/.env"]
    assert leak["severity"] in ("high", "medium") and "Tr0ub4dor" not in str(leak)
    assert "leak" not in files["alice/docs/README.md"]
    assert ("CodeFile:bob/acme-app/config/.env", "Repository:bob/acme-app", "in repo") in r.links
    assert [lbl for e, lbl in r.children if e.type == "Repository"] == [None, None]  # no edge from the domain
    assert r.props["github_possible_leaks"] == 1
    from recongraph.engine import is_flagged
    assert is_flagged(leak)


def test_flatten_unpacks_groups():
    from recongraph.engine import Graph, flatten
    member = {"node": {"group": "nodes", "data": {"id": "Domain:a.x.com", "type": "Domain", "value": "a.x.com", "props": {}}},
              "edges": [{"group": "edges", "data": {"id": "e1", "source": "Domain:x.com", "target": "Domain:a.x.com",
                                                    "label": "subdomain"}}]}
    g = {"elements": {"nodes": [
        {"data": {"id": "Domain:x.com", "type": "Domain", "value": "x.com", "props": {}}},
        {"data": {"id": "group:1", "group": True, "type": "Domain", "members": [member]}}],
        "edges": [{"data": {"id": "eg", "source": "Domain:x.com", "target": "group:1", "label": "1 Domains"}}]}}
    f = flatten(g)
    assert [n["data"]["id"] for n in f["elements"]["nodes"]] == ["Domain:x.com", "Domain:a.x.com"]
    assert [e["data"]["id"] for e in f["elements"]["edges"]] == ["e1"]
    assert "Domain:a.x.com" in Graph.load(g).nodes and "a.x.com" in report.build(g)


def test_invalid_input_is_rejected():
    from recongraph.model import invalid_reason
    bad = [("Domain", "@@"), ("Domain", "999.999.1.1"), ("Domain", "a@b"), ("URL", "http://"),
           ("IP", "1.2.3"), ("Email", "a@b"), ("ASN", "ASX"), ("Port", "1.2.3.4:99999")]
    good = [("Domain", "xn--bcher-kva.de"), ("Domain", "_dmarc.example.com"), ("IP", "2001:db8::1"),
            ("URL", "https://a.com/x"), ("Email", "a@b.co.uk"), ("ASN", "AS13335"), ("Port", "1.2.3.4:443"),
            ("Organization", "Acme Ltd, London")]
    assert all(invalid_reason(t, Entity(t, v).value) for t, v in bad)
    assert not any(invalid_reason(t, Entity(t, v).value) for t, v in good)


def test_cli_rejects_junk_and_missing_files(tmp_path, capsys):
    from recongraph import cli
    with pytest.raises(SystemExit, match="no valid targets"):
        cli.main(["scan", "@@", "999.999.1.1", "-q"])
    with pytest.raises(SystemExit, match="file not found"):
        cli.main(["diff", str(tmp_path / "nope.json"), str(tmp_path / "nope2.json")])
    (tmp_path / "bad.json").write_text("{not json")
    with pytest.raises(SystemExit, match="isn't valid JSON"):
        cli.main(["diff", str(tmp_path / "bad.json"), str(tmp_path / "bad.json")])


def test_false_positive_is_dismissed_everywhere():
    from recongraph.assessment import summarize
    from recongraph.engine import Graph, diff, is_flagged
    risky = {"takeover_risk": "dangling CNAME"}
    assert is_flagged(risky) and not is_flagged({**risky, "tags": ["false positive"]})
    assert is_flagged({**risky, "tags": ["reviewed"]})
    g = {"elements": {"nodes": [{"data": {"id": "Domain:s.a.com", "type": "Domain", "value": "s.a.com",
                                          "props": {**risky, "tags": ["false positive"]}}}], "edges": []}}
    html = report.build(g)
    assert "Subdomain takeover" not in html and "marked false positive" in html
    assert summarize(g)["categories"] == []
    old, new = Graph(), Graph()
    new.add("Domain", "s.a.com", {**risky, "tags": ["false positive"]})
    assert diff(old, new)["newly_flagged"] == []
