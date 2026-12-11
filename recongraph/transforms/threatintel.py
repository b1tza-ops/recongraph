"""Threat intel: is this IP / domain / URL / file hash known to be malicious?

One "Threat intel check" per entity type asks every source it can and records each answer:
  free, no key:  Spamhaus DROP (criminal IP ranges), Tor exit list, GreyNoise community (internet scanners)
  free key:      abuse.ch — URLhaus (malware URLs), ThreatFox (IOCs), MalwareBazaar (malware files)
                 AbuseIPDB (crowd-reported abuse)
Sources without a key are listed as skipped, so the result says exactly what was and wasn't checked.

Every hit is {source, verdict, detail, link, first_seen?}; verdict is malicious | suspicious | info | benign.
"""
from __future__ import annotations

import ipaddress
import json
import threading
import time

from .. import config
from ..model import Entity, TransformResult, hash_kind, transform
from .common import NotFound, get, get_json, host_of, is_domain, post_json

ABUSECH_HEADERS = lambda: {"Auth-Key": config.key("abusech")}  # noqa: E731
MAX_CHILDREN = 25
SEVERITY = {"malicious": 3, "suspicious": 2, "info": 1, "benign": 0}

# ---------------------------------------------------------------- cached public lists
_cache: dict[str, tuple[float, object]] = {}
_cache_lock = threading.Lock()


def _cached(name: str, ttl: float, load):
    with _cache_lock:
        hit = _cache.get(name)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
    value = load()
    with _cache_lock:
        _cache[name] = (time.time(), value)
    return value


def parse_drop(text: str) -> list[tuple[ipaddress._BaseNetwork, str]]:
    """Spamhaus DROP JSON lines: {"cidr": "1.10.16.0/20", "sblid": "SBL256894", "rir": "apnic"} (+ a metadata line)."""
    out = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
            out.append((ipaddress.ip_network(row["cidr"], strict=False), str(row.get("sblid", ""))))
        except (ValueError, KeyError, TypeError):
            continue
    return out


def _drop_list():
    def load():
        rows = []
        for v in ("v4", "v6"):  # Spamhaus asks: no more than once an hour
            rows += parse_drop(get(f"https://www.spamhaus.org/drop/drop_{v}.json").text)
        return rows
    return _cached("drop", 6 * 3600, load)


def parse_tor(text: str) -> set[str]:
    out = set()
    for line in text.splitlines():
        line = line.strip()
        try:
            out.add(ipaddress.ip_address(line).compressed)
        except ValueError:
            continue
    return out


def _tor_exits():
    return _cached("tor", 3600, lambda: parse_tor(get("https://check.torproject.org/torbulkexitlist").text))


# ---------------------------------------------------------------- parsers (pure, tested offline)
def drop_hit(ip: str, rows) -> dict | None:
    addr = ipaddress.ip_address(ip)
    for net, sbl in rows:
        if addr.version == net.version and addr in net:
            return {"source": "Spamhaus DROP", "verdict": "malicious",
                    "detail": f"in {net} — a range Spamhaus says is run by criminals or hijacked ({sbl})",
                    "link": f"https://check.spamhaus.org/sbl/query/{sbl}" if sbl else ""}
    return None


def parse_greynoise(d: dict) -> dict | None:
    if d.get("riot"):
        return {"source": "GreyNoise", "verdict": "benign",
                "detail": f"a known business service ({d.get('name') or 'RIOT dataset'}), not an attacker",
                "link": d.get("link", "")}
    if d.get("noise"):
        cls = d.get("classification") or "unknown"
        verdict = {"malicious": "malicious", "benign": "benign"}.get(cls, "info")
        what = {"malicious": "scanning the internet with malicious intent",
                "benign": "a known, harmless internet scanner"}.get(cls, "scanning the internet (intent unknown)")
        return {"source": "GreyNoise", "verdict": verdict, "detail": f"seen {what}",
                "link": d.get("link", ""), "last_seen": d.get("last_seen", "")}
    return None


def parse_abuseipdb(d: dict) -> dict | None:
    d = d.get("data") or {}
    score, reports = d.get("abuseConfidenceScore") or 0, d.get("totalReports") or 0
    if not reports:
        return None
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "info"
    return {"source": "AbuseIPDB", "verdict": verdict,
            "detail": f"abuse confidence {score}% from {reports} report(s) by {d.get('numDistinctUsers', '?')} users",
            "link": f"https://www.abuseipdb.com/check/{d.get('ipAddress', '')}", "last_seen": d.get("lastReportedAt") or ""}


def parse_urlhaus_host(d: dict, r: TransformResult) -> dict | None:
    if d.get("query_status") != "ok":
        return None
    urls = d.get("urls") or []
    online = sum(1 for u in urls if u.get("url_status") == "online")
    for u in urls[:MAX_CHILDREN]:
        r.add("URL", u.get("url", ""), "hosts malware URL", **_malicious("URLhaus", u.get("threat", "malware_download"),
              url_status=u.get("url_status"), tags=u.get("tags") or None, ti_first_seen=u.get("date_added")))
    return {"source": "URLhaus", "verdict": "malicious",
            "detail": f"{len(urls) or d.get('url_count', '?')} malware URL(s) reported here, {online} still online",
            "link": d.get("urlhaus_reference", ""), "first_seen": d.get("firstseen", "")}


def parse_urlhaus_url(d: dict, r: TransformResult) -> dict | None:
    if d.get("query_status") != "ok":
        return None
    for p in (d.get("payloads") or [])[:MAX_CHILDREN]:
        h = p.get("response_sha256") or p.get("response_md5")
        if h:
            r.add("Hash", h, "served file", **_malicious("URLhaus", p.get("signature") or "malware payload",
                  file_name=p.get("filename"), file_type=p.get("file_type"), ti_family=p.get("signature"),
                  ti_first_seen=p.get("firstseen")))
    threat = (d.get("threat") or "malware").replace("_", " ")
    return {"source": "URLhaus", "verdict": "malicious",
            "detail": f"{threat} URL, currently {d.get('url_status', 'unknown')}"
                      + (f" — tags: {', '.join(d['tags'])}" if d.get("tags") else ""),
            "link": d.get("urlhaus_reference", ""), "first_seen": d.get("date_added", "")}


def parse_urlhaus_payload(d: dict, r: TransformResult) -> dict | None:
    if d.get("query_status") != "ok":
        return None
    for u in (d.get("urls") or [])[:MAX_CHILDREN]:
        r.add("URL", u.get("url", ""), "distributed from", **_malicious("URLhaus", "malware download",
              url_status=u.get("url_status"), ti_first_seen=u.get("firstseen")))
    return {"source": "URLhaus", "verdict": "malicious",
            "detail": f"{d.get('signature') or 'malware'} ({d.get('file_type', '?')}), "
                      f"served from {d.get('url_count', len(d.get('urls') or []))} URL(s)",
            "first_seen": d.get("firstseen", ""), "family": d.get("signature") or ""}


def parse_threatfox(d: dict, r: TransformResult, value: str) -> dict | None:
    """search_ioc / search_hash. IPs are stored as ip:port and searches are wildcard, so keep exact matches only."""
    rows = d.get("data") if d.get("query_status") == "ok" else None
    if not isinstance(rows, list):
        return None
    v = value.lower()

    def matches(ioc: str) -> bool:
        ioc = (ioc or "").lower()
        return ioc == v or ioc.startswith(v + ":") or host_of(ioc) == v or ioc.startswith(f"[{v}]:")

    own = [x for x in rows if hash_kind(value) or matches(x.get("ioc", ""))]
    if not own:
        return None
    fams = sorted({x.get("malware_printable") for x in own if x.get("malware_printable")})
    kinds = sorted({(x.get("threat_type_desc") or x.get("threat_type") or "").strip() for x in own} - {""})
    for x in own:
        for s in (x.get("malware_samples") or [])[:10]:
            h = s.get("sha256_hash") or s.get("md5_hash")
            if h:
                r.add("Hash", h, "malware sample (ThreatFox)", **_malicious("ThreatFox", x.get("malware_printable") or "malware",
                      ti_family=x.get("malware_printable"), ti_first_seen=s.get("time_stamp")))
        if hash_kind(value):  # a hash: its IOCs are the C2 servers / URLs it talks to
            ioc, typ = x.get("ioc", ""), x.get("ioc_type", "")
            label = "talks to (ThreatFox)"
            if typ == "url":
                r.add("URL", ioc, label, **_malicious("ThreatFox", x.get("threat_type_desc") or "IOC"))
            elif typ == "domain" and is_domain(ioc):
                r.add("Domain", ioc, label, **_malicious("ThreatFox", x.get("threat_type_desc") or "IOC"))
            elif typ == "ip:port":
                r.add("IP", ioc.rsplit(":", 1)[0].strip("[]"), label, **_malicious("ThreatFox", x.get("threat_type_desc") or "C2"))
    best = max(own, key=lambda x: x.get("confidence_level") or 0)
    first = min((x.get("first_seen") or "" for x in own), default="") or ""
    return {"source": "ThreatFox", "verdict": "malicious" if (best.get("confidence_level") or 0) >= 50 else "suspicious",
            "detail": f"{', '.join(kinds) or 'indicator of compromise'}"
                      + (f" for {', '.join(fams[:4])}" if fams else "") + f" ({len(own)} report(s), "
                      f"confidence up to {best.get('confidence_level', '?')}%)",
            "link": f"https://threatfox.abuse.ch/ioc/{best.get('id')}/" if best.get("id") else "",
            "first_seen": first, "family": ", ".join(fams[:4])}


def parse_bazaar(d: dict) -> dict | None:
    rows = d.get("data") if d.get("query_status") == "ok" else None
    if not rows:
        return None
    s = rows[0]
    tags = [t for t in (s.get("tags") or []) if t]
    return {"source": "MalwareBazaar", "verdict": "malicious",
            "detail": f"known malware{(': ' + s['signature']) if s.get('signature') else ''} — "
                      f"{s.get('file_type') or s.get('file_type_mime') or 'file'}"
                      + (f" named {s['file_name']}" if s.get("file_name") else "")
                      + (f", tags: {', '.join(tags[:6])}" if tags else ""),
            "link": f"https://bazaar.abuse.ch/sample/{s.get('sha256_hash', '')}/",
            "first_seen": s.get("first_seen") or "", "family": s.get("signature") or "",
            "_file": {"file_name": s.get("file_name"), "file_type": s.get("file_type"), "file_size": s.get("file_size"),
                      "sha256": s.get("sha256_hash"), "md5": s.get("md5_hash"), "sha1": s.get("sha1_hash")}}


def _malicious(source: str, detail: str, **props) -> dict:
    """Props for a child entity that came out of a malware feed: it's flagged on arrival."""
    hit = {"source": source, "verdict": "malicious", "detail": str(detail).replace("_", " ")}
    return {"ti_hits": [hit], "ti_verdict": "malicious", "ti_malicious": True,
            **{k: v for k, v in props.items() if v not in (None, "", [])}}


# ---------------------------------------------------------------- running the checks
def _run(e: Entity, checks: list[tuple[str, str | None, object]]) -> TransformResult:
    """checks: (source name, key needed or None, fn(result) -> hit or None)."""
    r = TransformResult()
    hits, checked, skipped, errors = [], [], [], []
    for name, need, fn in checks:
        if need and not config.has_key(need):
            skipped.append(f"{name} (needs {config.KEYS[need].split(' (')[0]})")
            continue
        try:
            hit = fn(r)
        except NotFound:
            hit = None  # most services answer "never heard of it" with a 404
        except Exception as ex:  # one source failing mustn't lose the others
            errors.append(f"{name}: {ex}")
            continue
        checked.append(name)
        if hit:
            hits.append(hit)
    if not checked and not errors:
        raise RuntimeError("No threat-intel source could check this — add a free abuse.ch Auth-Key in Settings "
                           "(and an AbuseIPDB key for IPs)")
    if not checked:
        raise RuntimeError("; ".join(errors))
    for h in hits:
        h.pop("_file", None)
    worst = max((SEVERITY[h["verdict"]] for h in hits), default=-1)
    verdict = {3: "malicious", 2: "suspicious", 1: "noted", 0: "benign service", -1: "clean"}[worst]
    r.props.update({"ti_verdict": verdict, "ti_malicious": worst == 3, "ti_hits": hits, "ti_checked": checked,
                    "ti_skipped": skipped or None, "ti_errors": errors or None})
    fams = sorted({f.strip() for h in hits for f in (h.get("family") or "").split(",") if f.strip()})
    r.props["ti_family"] = ", ".join(fams) or None
    firsts = [h["first_seen"] for h in hits if h.get("first_seen") and h["verdict"] == "malicious"]
    r.props["ti_first_seen"] = min(firsts) if firsts else None
    return r


def _urlhaus(path: str, field: str, value: str):
    return post_json(f"https://urlhaus-api.abuse.ch/v1/{path}/", data={field: value}, headers=ABUSECH_HEADERS())


def _threatfox(body: dict):
    return post_json("https://threatfox-api.abuse.ch/api/v1/", json=body, headers=ABUSECH_HEADERS())


@transform("Threat intel check", "IP", "Is this IP known to be malicious? Spamhaus, Tor, GreyNoise (free); "
           "URLhaus, ThreatFox, AbuseIPDB (free keys)")
def ti_ip(e: Entity) -> TransformResult:
    ip = e.value
    if not ipaddress.ip_address(ip).is_global:
        raise RuntimeError(f"{ip} is a private / reserved address — threat feeds only cover public IPs")

    def tor(r):
        if ip in _tor_exits():
            return {"source": "Tor", "verdict": "info", "link": "",
                    "detail": "a Tor exit node: traffic from here could be anyone using Tor"}
    return _run(e, [
        ("Spamhaus DROP", None, lambda r: drop_hit(ip, _drop_list())),
        ("Tor exit list", None, tor),
        ("GreyNoise", None, lambda r: parse_greynoise(get_json(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers={"key": config.optional("greynoise")} if config.optional("greynoise") else {}))),
        ("URLhaus", "abusech", lambda r: parse_urlhaus_host(_urlhaus("host", "host", ip), r)),
        ("ThreatFox", "abusech", lambda r: parse_threatfox(_threatfox({"query": "search_ioc", "search_term": ip}), r, ip)),
        ("AbuseIPDB", "abuseipdb", lambda r: parse_abuseipdb(get_json(
            "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": config.key("abuseipdb"), "Accept": "application/json"}))),
    ])


@transform("Threat intel check", "Domain", "Is this domain known for malware, phishing or C2? URLhaus, ThreatFox "
           "(free abuse.ch key)")
def ti_domain(e: Entity) -> TransformResult:
    d = e.value
    return _run(e, [
        ("URLhaus", "abusech", lambda r: parse_urlhaus_host(_urlhaus("host", "host", d), r)),
        ("ThreatFox", "abusech", lambda r: parse_threatfox(_threatfox({"query": "search_ioc", "search_term": d}), r, d)),
    ])


@transform("Threat intel check", "URL", "Is this URL known to spread malware? URLhaus, ThreatFox (free abuse.ch key)")
def ti_url(e: Entity) -> TransformResult:
    u = e.value
    return _run(e, [
        ("URLhaus", "abusech", lambda r: parse_urlhaus_url(_urlhaus("url", "url", u), r)),
        ("ThreatFox", "abusech", lambda r: parse_threatfox(
            _threatfox({"query": "search_ioc", "search_term": u, "exact_match": True}), r, u)),
    ])


@transform("Threat intel check", "Hash", "Is this file known malware? MalwareBazaar, URLhaus, ThreatFox "
           "(free abuse.ch key). Only the hash is sent — never the file")
def ti_hash(e: Entity) -> TransformResult:
    h = e.value
    kind = hash_kind(h)
    field = {"MD5": "md5_hash", "SHA-256": "sha256_hash"}.get(kind)
    file_info: dict = {}

    def bazaar(r):
        hit = parse_bazaar(post_json("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": h},
                                     headers=ABUSECH_HEADERS()))
        if hit:
            file_info.update(hit["_file"])
        return hit
    checks = [("MalwareBazaar", "abusech", bazaar)]
    if field:  # URLhaus and ThreatFox take MD5 / SHA-256 only
        checks += [("URLhaus", "abusech", lambda r: parse_urlhaus_payload(_urlhaus("payload", field, h), r)),
                   ("ThreatFox", "abusech", lambda r: parse_threatfox(_threatfox({"query": "search_hash", "hash": h}), r, h))]
    r = _run(e, checks)
    r.props["hash_type"] = kind
    for k, v in file_info.items():
        if v and k not in ("sha256", "md5", "sha1"):
            r.props[k] = v
    for k in ("sha256", "md5", "sha1"):  # the other hashes of the same file
        if file_info.get(k) and file_info[k].lower() != h:
            r.props[f"{k}_hash"] = file_info[k].lower()
    return r
