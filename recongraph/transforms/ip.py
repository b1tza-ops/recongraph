"""IP transforms: reverse DNS, ASN/geo, open ports."""
import socket

import dns.reversename

from ..model import Entity, TransformResult, transform
from .common import NotFound, get_json, is_domain
from .domain import _query


@transform("To reverse DNS (PTR)", "IP", "PTR record hostnames")
def to_ptr(e: Entity) -> TransformResult:
    r = TransformResult()
    for rec in _query(dns.reversename.from_address(e.value).to_text(), "PTR"):
        r.add("Domain", rec.to_text().rstrip("."), "PTR")
    return r


def parse_ipwho(d: dict, r: TransformResult) -> None:
    if not d.get("success", True):
        raise RuntimeError(d.get("message", "lookup failed"))
    conn = d.get("connection") or {}
    if conn.get("asn"):
        r.add("ASN", f"AS{conn['asn']}", "announced by", org=conn.get("org"), isp=conn.get("isp"))
    if conn.get("org"):
        r.add("Organization", conn["org"], "owned by")
    loc = ", ".join(x for x in (d.get("city"), d.get("region"), d.get("country")) if x)
    if loc:
        r.add("Location", loc, "located in", lat=d.get("latitude"), lon=d.get("longitude"))
    for k in ("type", "country_code"):
        if d.get(k):
            r.props[k] = d[k]


@transform("To ASN & location", "IP", "ASN, owning organisation and geolocation (ipwho.is)")
def to_asn(e: Entity) -> TransformResult:
    r = TransformResult()
    parse_ipwho(get_json(f"https://ipwho.is/{e.value}"), r)
    return r


def parse_internetdb(d: dict, r: TransformResult) -> None:
    for p in d.get("ports", []):
        r.add("Port", f"{d.get('ip', '')}:{p}", "open port", port=p)
    for h in d.get("hostnames", []):
        if is_domain(h):
            r.add("Domain", h, "hostname")
    for c in d.get("cpes", []):
        r.add("Technology", c, "runs")
    if d.get("vulns"):
        r.props["vulns"] = d["vulns"]
    if d.get("tags"):
        r.props["tags"] = d["tags"]


@transform("To open ports (Shodan InternetDB)", "IP",
           "Passive: ports, hostnames, CPEs and known CVEs from Shodan's free InternetDB")
def to_ports(e: Entity) -> TransformResult:
    r = TransformResult()
    try:
        parse_internetdb(get_json(f"https://internetdb.shodan.io/{e.value}"), r)
    except NotFound:  # InternetDB has never seen this IP
        r.props["internetdb"] = "no data"
    return r


@transform("To IP addresses", "URL", "Resolve the URL's host")
def url_to_ip(e: Entity) -> TransformResult:
    from .common import host_of
    r = TransformResult()
    host = host_of(e.value)
    try:
        for info in {i[4][0] for i in socket.getaddrinfo(host, None)}:
            r.add("IP", info, "resolves to")
    except socket.gaierror:
        pass
    return r
