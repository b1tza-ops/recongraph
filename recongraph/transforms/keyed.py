"""Transforms that need an API key (set in Settings or via RECONGRAPH_<NAME>_KEY env var)."""
from .. import config
from ..model import Entity, TransformResult, transform
from .common import get_json, is_domain

# ---------- Shodan ----------


def parse_shodan_host(d: dict, r: TransformResult) -> None:
    ip = d.get("ip_str", "")
    for svc in d.get("data", []):
        product = " ".join(x for x in (svc.get("product"), svc.get("version")) if x)
        r.add("Port", f"{ip}:{svc.get('port')}", "open port", port=svc.get("port"),
              transport=svc.get("transport"), product=product or None,
              banner=(svc.get("data") or "")[:300])
        if product:
            r.add("Technology", product, "runs")
    for h in d.get("hostnames", []) + d.get("domains", []):
        if is_domain(h):
            r.add("Domain", h, "hostname")
    if d.get("org"):
        r.add("Organization", d["org"], "owned by")
    if d.get("asn"):
        r.add("ASN", d["asn"], "announced by")
    for k in ("os", "isp", "country_name", "city", "last_update"):
        if d.get(k):
            r.props[f"shodan_{k}"] = d[k]
    if d.get("vulns"):
        r.props["vulns"] = sorted(d["vulns"])


@transform("Shodan: host details", "IP", "Services, banners, versions, CVEs (Shodan API)", "shodan")
def shodan_host(e: Entity) -> TransformResult:
    r = TransformResult()
    parse_shodan_host(get_json(f"https://api.shodan.io/shodan/host/{e.value}",
                               params={"key": config.key("shodan")}), r)
    return r


# ---------- VirusTotal (v3) ----------

def _vt(path: str) -> dict:
    return get_json(f"https://www.virustotal.com/api/v3/{path}",
                    headers={"x-apikey": config.key("virustotal")})


@transform("VirusTotal: subdomains", "Domain", "Subdomains known to VirusTotal", "virustotal")
def vt_subdomains(e: Entity) -> TransformResult:
    r = TransformResult()
    for item in _vt(f"domains/{e.value}/subdomains?limit=40").get("data", []):
        r.add("Domain", item.get("id", ""), "subdomain (VT)")
    return r


@transform("VirusTotal: passive DNS", "Domain", "Historic IPs this domain resolved to", "virustotal")
def vt_domain_pdns(e: Entity) -> TransformResult:
    r = TransformResult()
    for item in _vt(f"domains/{e.value}/resolutions?limit=40").get("data", []):
        a = item.get("attributes", {})
        r.add("IP", a.get("ip_address", ""), "resolved to (historic)", seen=a.get("date"))
    return r


@transform("VirusTotal: passive DNS", "IP", "Domains historically pointed at this IP", "virustotal")
def vt_ip_pdns(e: Entity) -> TransformResult:
    r = TransformResult()
    for item in _vt(f"ip_addresses/{e.value}/resolutions?limit=40").get("data", []):
        a = item.get("attributes", {})
        r.add("Domain", a.get("host_name", ""), "hosted (historic)", seen=a.get("date"))
    return r


def _reputation(attrs: dict, r: TransformResult) -> None:
    stats = attrs.get("last_analysis_stats", {})
    r.props["vt_malicious"] = stats.get("malicious", 0)
    r.props["vt_suspicious"] = stats.get("suspicious", 0)
    r.props["vt_reputation"] = attrs.get("reputation")
    if attrs.get("categories"):
        r.props["vt_categories"] = sorted(set(attrs["categories"].values()))


@transform("VirusTotal: reputation", "Domain", "Detections, reputation score, categories", "virustotal")
def vt_domain_rep(e: Entity) -> TransformResult:
    r = TransformResult()
    _reputation(_vt(f"domains/{e.value}").get("data", {}).get("attributes", {}), r)
    return r


@transform("VirusTotal: reputation", "IP", "Detections and reputation score", "virustotal")
def vt_ip_rep(e: Entity) -> TransformResult:
    r = TransformResult()
    _reputation(_vt(f"ip_addresses/{e.value}").get("data", {}).get("attributes", {}), r)
    return r
