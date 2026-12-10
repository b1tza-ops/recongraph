"""Threat-intel / passive DNS sources: AlienVault OTX, URLScan.io (free), SecurityTrails (key)."""
from .. import config
from ..model import Entity, TransformResult, transform
from .common import get_json, is_domain

# ---------- AlienVault OTX (free; key optional) ----------


def _otx(path: str) -> dict:
    key = config.optional("otx")
    return get_json(f"https://otx.alienvault.com/api/v1/indicators/{path}", timeout=30,
                    headers={"X-OTX-API-KEY": key} if key else {})


def parse_otx_pdns(d: dict, r: TransformResult, base: str | None, want: str) -> None:
    rows = d.get("passive_dns", [])
    r.props["otx_pdns_records"] = len(rows)
    for row in rows[:300]:
        if want == "IP":
            addr = row.get("address", "")
            if row.get("record_type") in ("A", "AAAA") and addr and addr != "NXDOMAIN":
                host = (row.get("hostname") or "").lower()
                label = "resolved to (OTX)" if host == base else f"{host} → (OTX)"
                r.add("IP", addr, label, first=row.get("first"), last=row.get("last"))
            host = (row.get("hostname") or "").lower()
            if base and host != base and host.endswith("." + base) and is_domain(host):
                r.add("Domain", host, "subdomain (OTX)")
        else:
            host = (row.get("hostname") or "").lower()
            if is_domain(host):
                r.add("Domain", host, "hosted (OTX)", first=row.get("first"), last=row.get("last"))


@transform("OTX: passive DNS", "Domain",
           "Historic IPs and subdomains seen by AlienVault OTX (free)")
def otx_domain(e: Entity) -> TransformResult:
    r = TransformResult()
    parse_otx_pdns(_otx(f"domain/{e.value}/passive_dns"), r, e.value.lower(), "IP")
    return r


@transform("OTX: passive DNS", "IP", "Domains historically seen on this IP (AlienVault OTX, free)")
def otx_ip(e: Entity) -> TransformResult:
    r = TransformResult()
    kind = "IPv6" if ":" in e.value else "IPv4"
    parse_otx_pdns(_otx(f"{kind}/{e.value}/passive_dns"), r, None, "Domain")
    return r


@transform("OTX: threat pulses", "Domain", "Is this domain in any OTX threat-intel pulses? (free)")
def otx_pulses_domain(e: Entity) -> TransformResult:
    return _pulses(f"domain/{e.value}/general")


@transform("OTX: threat pulses", "IP", "Is this IP in any OTX threat-intel pulses? (free)")
def otx_pulses_ip(e: Entity) -> TransformResult:
    return _pulses(f"{'IPv6' if ':' in e.value else 'IPv4'}/{e.value}/general")


def _pulses(path: str) -> TransformResult:
    r = TransformResult()
    info = _otx(path).get("pulse_info", {})
    r.props["otx_pulse_count"] = info.get("count", 0)
    names = [p.get("name") for p in info.get("pulses", [])[:10] if p.get("name")]
    if names:
        r.props["otx_pulses"] = names
    return r


# ---------- URLScan.io (free search; key optional) ----------

def parse_urlscan(d: dict, r: TransformResult, base: str) -> None:
    results = d.get("results", [])
    r.props["urlscan_scans"] = d.get("total", len(results))
    seen_urls = 0
    for res in results:
        page = res.get("page", {})
        host = (page.get("domain") or "").lower()
        if host and host != base and is_domain(host):
            r.add("Domain", host, "seen in scan" if not host.endswith("." + base) else "subdomain (urlscan)")
        if page.get("ip"):
            r.add("IP", page["ip"], "served from (urlscan)", country=page.get("country"))
        if page.get("asn"):
            r.add("ASN", page["asn"], "hosted in (urlscan)", org=page.get("asnname"))
        if page.get("server"):
            r.add("Technology", page["server"], "server (urlscan)")
        if page.get("url") and seen_urls < 25:
            r.add("URL", page["url"], "scanned page", scanned=res.get("task", {}).get("time"))
            seen_urls += 1


@transform("URLScan: scans", "Domain", "Past public urlscan.io scans: IPs, ASNs, servers, related hosts (free)")
def urlscan_domain(e: Entity) -> TransformResult:
    r = TransformResult()
    key = config.optional("urlscan")
    d = get_json("https://urlscan.io/api/v1/search/", params={"q": f"domain:{e.value}", "size": 100},
                 headers={"API-Key": key} if key else {})
    parse_urlscan(d, r, e.value.lower())
    return r


# ---------- SecurityTrails (key) ----------

@transform("SecurityTrails: subdomains", "Domain", "Large historic subdomain dataset (SecurityTrails API)",
           "securitytrails")
def st_subdomains(e: Entity) -> TransformResult:
    r = TransformResult()
    d = get_json(f"https://api.securitytrails.com/v1/domain/{e.value}/subdomains",
                 params={"children_only": "false"}, headers={"APIKEY": config.key("securitytrails")})
    subs = d.get("subdomains", [])
    r.props["securitytrails_subdomains"] = len(subs)
    for s in subs[:300]:
        r.add("Domain", f"{s}.{e.value}".lower(), "subdomain (ST)")
    return r
