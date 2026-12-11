"""Threat-intel parsers and the check runner, offline (response shapes from the services' API docs)."""
import pytest

from recongraph import config, explain, report
from recongraph.engine import flag_reasons, is_flagged
from recongraph.model import Entity, TransformResult, guess_type, invalid_reason, normalise
from recongraph.timeline import events
from recongraph.transforms import threatintel as ti
from recongraph.transforms.common import NotFound

SHA = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d"


# ---------------------------------------------------------------- Hash entity
def test_hash_entity_type():
    assert guess_type(SHA.upper()) == "Hash" and guess_type("44d88612fea8a8f36de82e1278abb02f") == "Hash"
    assert guess_type("deadbeef.com") == "Domain"
    assert normalise("Hash", " " + SHA.upper() + " ") == SHA
    assert invalid_reason("Hash", SHA) is None
    assert invalid_reason("Hash", "abc123") and invalid_reason("Hash", "z" * 64)


# ---------------------------------------------------------------- free lists
def test_spamhaus_drop_and_tor_lists():
    rows = ti.parse_drop('{"cidr":"192.0.2.0/24","sblid":"SBL1","rir":"arin"}\n'
                         '{"cidr":"2001:db8::/32","sblid":"SBL2","rir":"ripencc"}\n'
                         '{"type":"metadata","timestamp":1,"records":2}\nnot json\n')
    assert len(rows) == 2
    hit = ti.drop_hit("192.0.2.77", rows)
    assert hit["verdict"] == "malicious" and "SBL1" in hit["detail"]
    assert ti.drop_hit("198.51.100.1", rows) is None
    assert ti.drop_hit("2001:db8::1", rows)["source"] == "Spamhaus DROP"
    assert ti.parse_tor("1.2.3.4\n# c\n\n2001:db8::1\nbad\n") == {"1.2.3.4", "2001:db8::1"}


def test_greynoise_and_abuseipdb():
    assert ti.parse_greynoise({"ip": "8.8.8.8", "noise": False, "riot": True, "classification": "benign",
                               "name": "Google Public DNS"})["verdict"] == "benign"
    bad = ti.parse_greynoise({"noise": True, "riot": False, "classification": "malicious", "last_seen": "2026-12-01"})
    assert bad["verdict"] == "malicious" and "malicious intent" in bad["detail"]
    assert ti.parse_greynoise({"noise": True, "classification": "unknown"})["verdict"] == "info"
    assert ti.parse_greynoise({"noise": False, "riot": False}) is None
    a = ti.parse_abuseipdb({"data": {"ipAddress": "1.2.3.4", "abuseConfidenceScore": 100, "totalReports": 812,
                                     "numDistinctUsers": 190, "lastReportedAt": "2026-12-10T08:00:00+00:00"}})
    assert a["verdict"] == "malicious" and "812 report" in a["detail"]
    assert ti.parse_abuseipdb({"data": {"abuseConfidenceScore": 30, "totalReports": 2}})["verdict"] == "suspicious"
    assert ti.parse_abuseipdb({"data": {"abuseConfidenceScore": 0, "totalReports": 0}}) is None


# ---------------------------------------------------------------- abuse.ch
URLHAUS_HOST = {"query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/host/evil.test/",
                "host": "evil.test", "firstseen": "2026-11-01 10:00:00 UTC", "url_count": "2",
                "urls": [{"url": "http://evil.test/bins/x86", "url_status": "online", "threat": "malware_download",
                          "date_added": "2026-11-01 10:00:00 UTC", "tags": ["elf", "mirai"]},
                         {"url": "http://evil.test/a.sh", "url_status": "offline", "threat": "malware_download",
                          "date_added": "2026-11-02 10:00:00 UTC", "tags": None}]}


def test_urlhaus_host_adds_flagged_malware_urls():
    r = TransformResult()
    hit = ti.parse_urlhaus_host(URLHAUS_HOST, r)
    assert hit["verdict"] == "malicious" and "2 malware URL(s)" in hit["detail"] and "1 still online" in hit["detail"]
    urls = {e.value: (e.props, lbl) for e, lbl in r.children}
    props, lbl = urls["http://evil.test/bins/x86"]
    assert lbl == "hosts malware URL" and props["ti_malicious"] and props["tags"] == ["elf", "mirai"]
    assert is_flagged(props)
    assert ti.parse_urlhaus_host({"query_status": "no_results"}, TransformResult()) is None


def test_urlhaus_url_and_payload():
    r = TransformResult()
    hit = ti.parse_urlhaus_url({"query_status": "ok", "url_status": "online", "threat": "malware_download",
                                "tags": ["Mozi"], "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/",
                                "payloads": [{"filename": "Mozi.m", "file_type": "elf", "response_sha256": SHA,
                                              "signature": "Mozi", "firstseen": "2026-11-01"}]}, r)
    assert "malware download URL, currently online — tags: Mozi" == hit["detail"]
    [(h, lbl)] = r.children
    assert (h.type, h.value, lbl, h.props["ti_family"]) == ("Hash", SHA, "served file", "Mozi")
    r = TransformResult()
    hit = ti.parse_urlhaus_payload({"query_status": "ok", "signature": "Mozi", "file_type": "elf", "url_count": "3",
                                    "firstseen": "2026-10-01 00:00:00", "urls": [{"url": "http://1.2.3.4:5555/i"}]}, r)
    assert hit["family"] == "Mozi" and "3 URL(s)" in hit["detail"]
    assert r.children[0][0].value == "http://1.2.3.4:5555/i"


THREATFOX = {"query_status": "ok", "data": [
    {"id": "41", "ioc": "139.180.203.104:443", "threat_type": "botnet_cc", "threat_type_desc": "Botnet C&C",
     "ioc_type": "ip:port", "malware_printable": "Cobalt Strike", "confidence_level": 75,
     "first_seen": "2020-12-06 09:10:23 UTC",
     "malware_samples": [{"time_stamp": "2021-03-23 08:18:06 UTC", "md5_hash": "5b7e82e051ade4b14d163eea2a17bf8b",
                          "sha256_hash": SHA}]},
    {"id": "42", "ioc": "139.180.203.1040:80", "threat_type_desc": "Botnet C&C", "ioc_type": "ip:port",
     "malware_printable": "Other", "confidence_level": 100},  # wildcard match on a different IP
]}


def test_threatfox_keeps_exact_matches_only():
    r = TransformResult()
    hit = ti.parse_threatfox(THREATFOX, r, "139.180.203.104")
    assert hit["verdict"] == "malicious" and "Cobalt Strike" in hit["detail"] and "Other" not in hit["detail"]
    assert hit["link"] == "https://threatfox.abuse.ch/ioc/41/"
    assert [(e.type, lbl) for e, lbl in r.children] == [("Hash", "malware sample (ThreatFox)")]
    assert ti.parse_threatfox({"query_status": "no_result", "data": "Your search did not yield any results"},
                              TransformResult(), "1.1.1.1") is None


def test_threatfox_hash_lists_its_c2_servers():
    r = TransformResult()
    ti.parse_threatfox({"query_status": "ok", "data": [
        {"id": "9", "ioc": "harold.jetos.com:3606", "ioc_type": "domain", "threat_type_desc": "Botnet C&C",
         "malware_printable": "WSH RAT", "confidence_level": 100},
        {"id": "10", "ioc": "http://harold.jetos.com:3606/is-ready", "ioc_type": "url", "confidence_level": 100},
        {"id": "11", "ioc": "203.0.113.9:8080", "ioc_type": "ip:port", "confidence_level": 100}]}, r, SHA)
    got = {(e.type, e.value) for e, _ in r.children}
    assert ("URL", "http://harold.jetos.com:3606/is-ready") in got and ("IP", "203.0.113.9") in got
    assert all(e.props["ti_malicious"] for e, _ in r.children)


def test_bazaar():
    hit = ti.parse_bazaar({"query_status": "ok", "data": [{"sha256_hash": SHA, "md5_hash": "a" * 32, "file_name": "x86",
                                                            "file_type": "elf", "signature": "Mirai",
                                                            "tags": ["elf", "mirai"], "first_seen": "2026-12-01 01:00:00"}]})
    assert hit["family"] == "Mirai" and "known malware: Mirai — elf named x86, tags: elf, mirai" == hit["detail"]
    assert ti.parse_bazaar({"query_status": "hash_not_found"}) is None


# ---------------------------------------------------------------- the check runner
@pytest.fixture
def keys(monkeypatch):
    have = set()
    monkeypatch.setattr(config, "has_key", lambda name: name in have)
    monkeypatch.setattr(config, "key", lambda name: "K")
    monkeypatch.setattr(config, "optional", lambda name: "")
    return have


def test_ip_check_without_keys_uses_free_sources(keys, monkeypatch):
    monkeypatch.setattr(ti, "_drop_list", lambda: ti.parse_drop('{"cidr":"45.155.205.0/24","sblid":"SBL9"}'))
    monkeypatch.setattr(ti, "_tor_exits", lambda: {"45.155.205.5"})
    monkeypatch.setattr(ti, "get_json", lambda url, **kw: (_ for _ in ()).throw(NotFound("404")))
    r = ti.ti_ip(Entity("IP", "45.155.205.5"))
    p = r.props
    assert p["ti_verdict"] == "malicious" and p["ti_malicious"]
    assert p["ti_checked"] == ["Spamhaus DROP", "Tor exit list", "GreyNoise"]
    assert [s.split(" (")[0] for s in p["ti_skipped"]] == ["URLhaus", "ThreatFox", "AbuseIPDB"]
    assert {h["source"] for h in p["ti_hits"]} == {"Spamhaus DROP", "Tor"}
    assert "known malicious — Spamhaus DROP" in flag_reasons(p)[0]


def test_clean_ip_and_one_failing_source(keys, monkeypatch):
    keys.add("abusech")
    monkeypatch.setattr(ti, "_drop_list", lambda: [])
    monkeypatch.setattr(ti, "_tor_exits", lambda: set())
    monkeypatch.setattr(ti, "get_json", lambda url, **kw: {"noise": False, "riot": False})

    def post(url, **kw):
        if "threatfox" in url:
            raise RuntimeError("threatfox-api.abuse.ch timed out")
        return {"query_status": "no_results"}
    monkeypatch.setattr(ti, "post_json", post)
    p = ti.ti_ip(Entity("IP", "94.102.61.20")).props
    assert p["ti_verdict"] == "clean" and not p["ti_malicious"] and not is_flagged(p)
    assert "URLhaus" in p["ti_checked"] and p["ti_errors"] == ["ThreatFox: threatfox-api.abuse.ch timed out"]
    facts = explain.threat_facts("94.102.61.20", p)
    assert facts[0] == "None of the threat feeds checked know 94.102.61.20 as malicious."
    assert any("Couldn't reach" in f for f in facts) and any("Clean only means" in f for f in facts)


def test_private_ip_and_no_keys_give_clear_errors(keys):
    with pytest.raises(RuntimeError, match="private"):
        ti.ti_ip(Entity("IP", "10.0.0.5"))
    with pytest.raises(RuntimeError, match="abuse.ch Auth-Key"):
        ti.ti_hash(Entity("Hash", SHA))


def test_hash_check_end_to_end(keys, monkeypatch):
    keys.add("abusech")
    sent = []

    def post(url, **kw):
        sent.append((url, kw.get("data") or kw.get("json")))
        if "mb-api" in url:
            return {"query_status": "ok", "data": [{"sha256_hash": SHA, "md5_hash": "a" * 32, "sha1_hash": "b" * 40,
                                                    "file_name": "x86", "file_type": "elf", "signature": "Mirai",
                                                    "first_seen": "2026-12-01 01:00:00"}]}
        return {"query_status": "no_results"}
    monkeypatch.setattr(ti, "post_json", post)
    p = ti.ti_hash(Entity("Hash", SHA)).props
    assert p["ti_family"] == "Mirai" and p["file_name"] == "x86" and p["md5_hash"] == "a" * 32
    assert p["hash_type"] == "SHA-256" and p["ti_first_seen"] == "2026-12-01 01:00:00"
    assert all(SHA in str(body) for _, body in sent)  # only the hash is ever sent
    # SHA-1: URLhaus / ThreatFox don't take it, so only MalwareBazaar is asked
    sent.clear()
    ti.ti_hash(Entity("Hash", "b" * 40))
    assert [u for u, _ in sent] == ["https://mb-api.abuse.ch/api/v1/"]


def test_threat_results_flow_into_report_and_timeline():
    p = {"ti_verdict": "malicious", "ti_malicious": True, "ti_family": "Mirai", "ti_first_seen": "2026-12-01 01:00:00 UTC",
         "ti_hits": [{"source": "MalwareBazaar", "verdict": "malicious", "detail": "known malware: Mirai"}]}
    g = {"elements": {"nodes": [{"data": {"id": f"Hash:{SHA}", "type": "Hash", "value": SHA, "props": p}}], "edges": []}}
    html = report.build(g)
    assert "Threat intel: known malicious (Mirai) — MalwareBazaar: known malware: Mirai" in html
    ev = events(g)
    assert ev[0]["kind"] == "threat" and ev[0]["when"].startswith("2026-12-01T01:00")
