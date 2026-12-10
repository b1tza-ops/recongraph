"""Domain transforms: DNS records, crt.sh subdomains, website."""
import re

import dns.resolver
import dns.exception

from ..model import Entity, TransformResult, transform
from .common import NetworkError, get_json, is_domain

_resolver = dns.resolver.Resolver()
_resolver.lifetime = 8


def _query(name: str, rtype: str, strict: bool = False) -> list:
    """strict=True raises a readable error when the name doesn't exist at all."""
    try:
        return list(_resolver.resolve(name, rtype))
    except dns.resolver.NXDOMAIN:
        if strict:
            raise RuntimeError(f"NXDOMAIN — {name} does not exist (check the spelling)") from None
        return []
    except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []


@transform("To IP addresses", "Domain", "DNS A and AAAA records")
def to_ips(e: Entity) -> TransformResult:
    r = TransformResult()
    for rtype in ("A", "AAAA"):
        for rec in _query(e.value, rtype, strict=True):
            r.add("IP", rec.to_text(), rtype)
    return r


@transform("To mail servers (MX)", "Domain", "DNS MX records")
def to_mx(e: Entity) -> TransformResult:
    r = TransformResult()
    for rec in sorted(_query(e.value, "MX", strict=True), key=lambda x: x.preference):
        r.add("Domain", rec.exchange.to_text().rstrip("."), "MX",
              role="mail server", priority=rec.preference)
    return r


@transform("To name servers (NS)", "Domain", "DNS NS records")
def to_ns(e: Entity) -> TransformResult:
    r = TransformResult()
    for rec in _query(e.value, "NS", strict=True):
        r.add("Domain", rec.to_text().rstrip("."), "NS", role="name server")
    return r


@transform("To TXT / SPF records", "Domain",
           "Stores TXT records on the node; SPF includes become linked domains")
def to_txt(e: Entity) -> TransformResult:
    r = TransformResult()
    txts = [b"".join(rec.strings).decode(errors="replace") for rec in _query(e.value, "TXT", strict=True)]
    r.props["txt"] = txts
    for t in txts:
        if t.lower().startswith("v=spf1"):
            r.props["spf"] = t
            for inc in re.findall(r"include:([^\s]+)", t):
                r.add("Domain", inc, "SPF include")
    dmarc = _query(f"_dmarc.{e.value}", "TXT")
    if dmarc:
        r.props["dmarc"] = b"".join(dmarc[0].strings).decode(errors="replace")
    return r


def parse_crtsh(rows: list, base: str, limit: int = 200) -> list[str]:
    base = base.lower()
    names: set[str] = set()
    for row in rows:
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n != base and n.endswith("." + base) and is_domain(n):
                names.add(n)
    return sorted(names)[:limit]


@transform("To subdomains (cert logs)", "Domain",
           "Subdomains from certificate transparency logs (crt.sh, falls back to CertSpotter)")
def to_subdomains(e: Entity) -> TransformResult:
    r = TransformResult()
    try:
        rows = get_json("https://crt.sh/", params={"q": f"%.{e.value}", "output": "json"}, timeout=60)
        if not isinstance(rows, list):
            raise NetworkError("crt.sh returned an unexpected response")
        subs, r.props["subdomain_source"] = parse_crtsh(rows, e.value), "crt.sh"
    except NetworkError as first:  # crt.sh is frequently overloaded (502/503/timeouts) -> CertSpotter
        try:
            rows = get_json("https://api.certspotter.com/v1/issuances", params={
                "domain": e.value, "include_subdomains": "true", "expand": "dns_names"})
        except NetworkError as second:
            raise NetworkError(f"both certificate-log sources failed — crt.sh: {first}; CertSpotter: {second}") from None
        subs = parse_crtsh([{"name_value": "\n".join(x.get("dns_names", []))} for x in rows if isinstance(x, dict)],
                           e.value)
        r.props["subdomain_source"] = "certspotter (crt.sh unavailable)"
    for s in subs:
        r.add("Domain", s, "subdomain")
    r.props["subdomain_count"] = len(subs)
    return r


@transform("To website", "Domain", "Creates the https:// URL entity for this domain")
def to_website(e: Entity) -> TransformResult:
    r = TransformResult()
    r.add("URL", f"https://{e.value}", "website")
    return r
