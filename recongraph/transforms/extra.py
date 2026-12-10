"""Extra free transforms: ASN prefixes, Wayback Machine, TLS certificate, reverse IP."""
import socket
import ssl
from urllib.parse import urlparse

from ..model import Entity, TransformResult, transform
from .common import get, get_json, host_of, is_domain

# ---------- ASN (RIPEstat, free, no key) ----------


def _asn_num(value: str) -> str:
    return value.upper().removeprefix("AS").strip()


@transform("To announced prefixes", "ASN", "IP ranges this ASN announces (RIPEstat)")
def asn_prefixes(e: Entity) -> TransformResult:
    r = TransformResult()
    d = get_json("https://stat.ripe.net/data/announced-prefixes/data.json",
                 params={"resource": f"AS{_asn_num(e.value)}"})
    prefixes = [p["prefix"] for p in d.get("data", {}).get("prefixes", [])]
    r.props["prefix_count"] = len(prefixes)
    for p in prefixes[:100]:
        r.add("Netblock", p, "announces")
    if len(prefixes) > 100:
        r.props["prefixes_truncated"] = True
    return r


@transform("To owner", "ASN", "Organisation holding this ASN (RIPEstat)")
def asn_owner(e: Entity) -> TransformResult:
    r = TransformResult()
    d = get_json("https://stat.ripe.net/data/as-overview/data.json",
                 params={"resource": f"AS{_asn_num(e.value)}"}).get("data", {})
    if d.get("holder"):
        r.add("Organization", d["holder"], "held by")
    r.props["announced"] = d.get("announced")
    return r


@transform("To WHOIS (RDAP)", "Netblock", "Owner of this IP range")
def netblock_whois(e: Entity) -> TransformResult:
    from .whois import parse_rdap
    r = TransformResult()
    parse_rdap(get_json(f"https://rdap.org/ip/{e.value}"), r)
    return r


# ---------- Wayback Machine ----------

INTERESTING = (".php", ".asp", ".aspx", ".jsp", ".env", ".bak", ".old", ".sql", ".zip", ".tar",
               ".gz", ".config", ".xml", ".json", ".log", ".txt", "admin", "login", "api/",
               "upload", "backup", "debug", "wp-json", "graphql", "swagger", ".git")


def parse_wayback(rows: list, base: str, url_limit: int = 40) -> tuple[list[str], list[str], int]:
    urls = [r[0] for r in rows[1:] if r] if rows and rows[0] == ["original"] else [r[0] for r in rows if r]
    hosts, interesting = [], []
    for u in urls:
        h = (urlparse(u if "://" in u else "http://" + u).hostname or "").lower()
        if h and h != base and h.endswith("." + base) and is_domain(h) and h not in hosts:
            hosts.append(h)
        low = u.lower()
        if (any(k in low for k in INTERESTING) or "?" in u) and u not in interesting:
            interesting.append(u)
    return hosts, interesting[:url_limit], len(urls)


@transform("To archived URLs (Wayback)", "Domain",
           "Historic subdomains + interesting old URLs (params, admin, backups) from archive.org")
def wayback(e: Entity) -> TransformResult:
    r = TransformResult()
    rows = get_json("https://web.archive.org/cdx/search/cdx", timeout=60, params={
        "url": f"*.{e.value}/*", "output": "json", "fl": "original",
        "collapse": "urlkey", "limit": "5000"})
    hosts, urls, total = parse_wayback(rows, e.value.lower())
    r.props["wayback_urls"] = total
    for h in hosts:
        r.add("Domain", h, "archived subdomain")
    for u in urls:
        r.add("URL", u, "archived URL")
    return r


# ---------- TLS certificate (direct connection to the site) ----------

def parse_cert(cert: dict, r: TransformResult, host: str) -> None:
    subj = dict(x[0] for x in cert.get("subject", ()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    cn = subj.get("commonName", host)
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    r.add("Certificate", f"{cn} ({cert.get('serialNumber', '')[-8:]})", "certificate",
          issuer=issuer.get("organizationName") or issuer.get("commonName"),
          not_before=cert.get("notBefore"), not_after=cert.get("notAfter"), sans=sans)
    if subj.get("organizationName"):
        r.add("Organization", subj["organizationName"], "cert subject")
    for s in sans:
        s = s.lstrip("*.").lower()
        if s != host and is_domain(s):
            r.add("Domain", s, "same certificate")
    r.props["tls_expires"] = cert.get("notAfter")


@transform("To TLS certificate", "Domain", "Live certificate: issuer, expiry, other names (SANs)")
def domain_cert(e: Entity) -> TransformResult:
    return _cert(e.value.lower(), 443)


@transform("To TLS certificate", "URL", "Live certificate: issuer, expiry, other names (SANs)")
def url_cert(e: Entity) -> TransformResult:
    u = urlparse(e.value if "://" in e.value else "https://" + e.value)
    return _cert(host_of(e.value), u.port or 443)


def _cert(host: str, port: int) -> TransformResult:
    r = TransformResult()
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                parse_cert(s.getpeercert(), r, host)
                r.props["tls_version"] = s.version()
    except ssl.SSLCertVerificationError as ex:
        r.props["tls_error"] = ex.verify_message or str(ex)  # a finding in itself
    return r


# ---------- Reverse IP (HackerTarget free tier, ~50/day) ----------

@transform("To co-hosted domains", "IP", "Other domains on this IP (HackerTarget, ~50 free lookups/day)")
def reverse_ip(e: Entity) -> TransformResult:
    r = TransformResult()
    text = get("https://api.hackertarget.com/reverseiplookup/", params={"q": e.value}).text
    if "API count exceeded" in text or text.startswith("error"):
        raise RuntimeError(text.strip()[:120])
    hosts = [h.strip().lower() for h in text.splitlines() if is_domain(h.strip())]
    r.props["cohosted_count"] = len(hosts)
    for h in hosts[:100]:
        r.add("Domain", h, "hosts")
    return r
