"""v0.4 transforms: zone transfer check, robots/security.txt, IP -> netblock."""
import ipaddress
import re
from urllib.parse import urljoin

import dns.query
import dns.zone
import dns.exception

from ..model import Entity, TransformResult, transform
from .common import EMAIL_RE, _session, host_of, is_domain, limited, normalise_url
from .domain import _query

# ---------- AXFR ----------


@transform("Check zone transfer (AXFR) ⚡", "Domain",
           "ACTIVE: asks each name server for a full zone copy — if allowed, every record leaks", active=True)
def axfr(e: Entity) -> TransformResult:
    r = TransformResult()
    nss = [x.to_text().rstrip(".") for x in _query(e.value, "NS", strict=True)]
    if not nss:
        r.props["axfr"] = "no name servers found"
        return r
    results = {}
    for ns in nss:
        ips = [a.to_text() for a in _query(ns, "A")]
        if not ips:
            results[ns] = "could not resolve"
            continue
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ips[0], e.value, timeout=8, lifetime=15))
        except (dns.exception.DNSException, OSError, EOFError, ConnectionError) as ex:
            results[ns] = f"refused ({type(ex).__name__})"
            continue
        names = sorted({f"{n}.{e.value}".lower() for n in zone.nodes.keys() if str(n) not in ("@", "*")})
        results[ns] = f"ALLOWED — {len(names)} names leaked"
        r.props["axfr_vulnerable"] = True
        for n in names[:200]:
            if is_domain(n):
                r.add("Domain", n, "from AXFR")
    r.props["axfr"] = results
    return r


# ---------- robots.txt / security.txt / sitemap ----------

def parse_robots(text: str, base: str) -> tuple[list[str], list[str]]:
    paths, sitemaps = [], []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        m = re.match(r"(?i)(dis)?allow:\s*(\S+)", line)
        if m and m.group(2) not in ("/", "*") and "*" not in m.group(2):
            u = urljoin(base, m.group(2))
            if u not in paths:
                paths.append(u)
        m = re.match(r"(?i)sitemap:\s*(\S+)", line)
        if m:
            sitemaps.append(m.group(1))
    return paths, sitemaps


def parse_security_txt(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        m = re.match(r"(?i)^(contact|policy|hiring|expires|encryption|acknowledgments|preferred-languages):\s*(.+)$",
                     line.strip())
        if m:
            out.setdefault(m.group(1).lower(), []).append(m.group(2).strip())
    return out


def _fetch_text(url: str) -> str | None:
    try:
        with limited(host_of(url)):
            resp = _session.get(url, timeout=12, allow_redirects=True)
    except Exception:
        return None
    ctype = resp.headers.get("content-type", "")
    if resp.status_code != 200 or "html" in ctype:  # many sites return their 404 page as 200 HTML
        return None
    return resp.text[:500_000]


@transform("To robots.txt / security.txt", "URL",
           "Hidden paths from robots.txt, sitemaps, and security contacts from security.txt")
def robots_security(e: Entity) -> TransformResult:
    r = TransformResult()
    base = normalise_url(e.value)
    root = f"{base.split('://')[0]}://{host_of(base)}/"
    robots = _fetch_text(urljoin(root, "robots.txt"))
    if robots is not None:
        paths, sitemaps = parse_robots(robots, root)
        r.props["robots_paths"] = len(paths)
        r.props["sitemaps"] = sitemaps
        for p in paths[:40]:
            r.add("URL", p, "robots.txt")
    else:
        r.props["robots"] = "none"
    sec = _fetch_text(urljoin(root, ".well-known/security.txt")) or _fetch_text(urljoin(root, "security.txt"))
    if sec:
        info = parse_security_txt(sec)
        r.props["security_txt"] = info
        for c in info.get("contact", []):
            for m in EMAIL_RE.findall(c):
                r.add("Email", m.lower(), "security contact")
    else:
        r.props["security_txt"] = "none"
    return r


# ---------- IP -> netblock ----------

def rdap_to_cidrs(data: dict) -> list[str]:
    if data.get("cidr0_cidrs"):
        out = []
        for c in data["cidr0_cidrs"]:
            prefix = c.get("v4prefix") or c.get("v6prefix")
            if prefix:
                out.append(f"{prefix}/{c.get('length')}")
        if out:
            return out
    try:
        start = ipaddress.ip_address(data["startAddress"])
        end = ipaddress.ip_address(data["endAddress"])
        return [str(n) for n in ipaddress.summarize_address_range(start, end)]
    except (KeyError, ValueError, TypeError):
        return []


@transform("To netblock", "IP", "The allocated IP range containing this address (RDAP)")
def ip_netblock(e: Entity) -> TransformResult:
    from .common import get_json
    r = TransformResult()
    data = get_json(f"https://rdap.org/ip/{e.value}")
    for c in rdap_to_cidrs(data)[:8]:
        r.add("Netblock", c, "part of", name=data.get("name"), handle=data.get("handle"))
    return r
