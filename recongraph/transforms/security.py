"""Security checks: CNAME, subdomain takeover, email security (SPF/DMARC/DKIM/MTA-STS)."""
import re

from ..model import Entity, TransformResult, transform
from .common import _session, limited
from .domain import _query, _resolver
import dns.resolver
import dns.exception

# ---------- CNAME ----------


@transform("To CNAME", "Domain", "Canonical name (alias) records")
def to_cname(e: Entity) -> TransformResult:
    r = TransformResult()
    for rec in _query(e.value, "CNAME"):
        r.add("Domain", rec.target.to_text().rstrip("."), "CNAME", role="alias target")
    return r


# ---------- Subdomain takeover ----------
# (provider suffix, body fingerprint or None = NXDOMAIN-only check)
# Based on the public "can-i-take-over-xyz" research. Results are *possible* risks to verify by hand.
TAKEOVER = [
    ("github.io", "There isn't a GitHub Pages site here"),
    ("herokuapp.com", "No such app"),
    ("herokudns.com", "No such app"),
    ("s3.amazonaws.com", "NoSuchBucket"),
    ("amazonaws.com", "NoSuchBucket"),
    ("cloudfront.net", "The request could not be satisfied"),
    ("azurewebsites.net", None),
    ("cloudapp.net", None),
    ("cloudapp.azure.com", None),
    ("trafficmanager.net", None),
    ("blob.core.windows.net", "The specified resource does not exist"),
    ("azureedge.net", None),
    ("myshopify.com", "Sorry, this shop is currently unavailable"),
    ("surge.sh", "project not found"),
    ("bitbucket.io", "Repository not found"),
    ("readthedocs.io", "unknown to Read the Docs"),
    ("pantheonsite.io", "404 error unknown site"),
    ("fastly.net", "Fastly error: unknown domain"),
    ("zendesk.com", "Help Center Closed"),
    ("wordpress.com", "Do you want to register"),
    ("ghost.io", "Domain error"),
    ("helpscoutdocs.com", "No settings were found for this company"),
    ("helpjuice.com", "We could not find what you're looking for"),
    ("tilda.ws", "Please renew your subscription"),
    ("webflow.io", "The page you are looking for doesn't exist or has been moved"),
]


def cname_chain(name: str, depth: int = 6) -> list[str]:
    chain = []
    for _ in range(depth):
        recs = _query(name, "CNAME")
        if not recs:
            break
        name = recs[0].target.to_text().rstrip(".").lower()
        chain.append(name)
    return chain


def resolves(name: str) -> bool:
    for rtype in ("A", "AAAA"):
        try:
            _resolver.resolve(name, rtype)
            return True
        except dns.resolver.NXDOMAIN:
            return False
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
    return False


def assess_takeover(chain: list[str], target_resolves: bool, body: str | None) -> str | None:
    """Returns a human-readable risk string, or None."""
    if not chain:
        return None
    final = chain[-1]
    for suffix, fp in TAKEOVER:
        if final == suffix or final.endswith("." + suffix):
            if not target_resolves:
                return f"CNAME → {final} ({suffix}) does not resolve — dangling record, possible takeover"
            if fp and body and fp.lower() in body.lower():
                return f"CNAME → {final} ({suffix}) shows unclaimed-resource page ('{fp}') — possible takeover"
            return None
    if not target_resolves:
        return f"CNAME → {final} does not resolve — dangling record (check if the target can be registered)"
    return None


@transform("Check subdomain takeover", "Domain",
           "Dangling CNAMEs to cloud services (GitHub Pages, Heroku, S3, Azure, Shopify…)")
def takeover(e: Entity) -> TransformResult:
    r = TransformResult()
    chain = cname_chain(e.value)
    r.props["cname_chain"] = chain
    if not chain:
        r.props["takeover"] = "no CNAME — not applicable"
        return r
    ok = resolves(chain[-1])
    body = None
    if ok:
        for scheme in ("https", "http"):
            try:  # raw fetch: unclaimed-resource pages are usually 404s, we need their body
                with limited(e.value):
                    body = _session.get(f"{scheme}://{e.value}", timeout=10).text[:200_000]
                break
            except Exception:
                continue
    risk = assess_takeover(chain, ok, body)
    r.props["takeover"] = "no issue found" if risk is None else "POSSIBLE"
    if risk:
        r.props["takeover_risk"] = risk
    r.add("Domain", chain[-1], "CNAME →", role="alias target")
    return r


# ---------- Email security ----------
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail",
                  "dkim", "smtp", "mandrill", "mxvault", "zoho", "protonmail", "fm1", "everlytickey1", "sig1"]


def _txt(name: str) -> list[str]:
    return [b"".join(x.strings).decode(errors="replace") for x in _query(name, "TXT")]


def analyse_email(spf_records: list[str], dmarc: list[str], has_mx: bool,
                  dkim_found: list[str], mta_sts: bool) -> tuple[dict, list[str]]:
    info: dict = {}
    issues: list[str] = []
    # SPF
    if not spf_records:
        issues.append("No SPF record" + (" (domain receives mail)" if has_mx else ""))
    elif len(spf_records) > 1:
        issues.append("Multiple SPF records — SPF will fail (permerror)")
    if spf_records:
        spf = spf_records[0]
        info["spf"] = spf
        lookups = len(re.findall(r"\b(include:|a\b|a:|mx\b|mx:|ptr|exists:|redirect=)", spf))
        info["spf_dns_lookups"] = lookups
        if lookups > 10:
            issues.append(f"SPF uses {lookups} DNS lookups (limit 10) — may fail")
        m = re.search(r"([+~?-])all\b", spf)
        if "+all" in spf or (spf.rstrip().endswith(" all")):
            issues.append("SPF '+all' lets anyone send as this domain")
        elif m and m.group(1) == "?":
            issues.append("SPF '?all' (neutral) gives no protection")
        elif not m and "redirect=" not in spf:
            issues.append("SPF has no 'all' mechanism")
    # DMARC
    d = next((x for x in dmarc if x.lower().startswith("v=dmarc1")), None)
    if not d:
        issues.append("No DMARC record — spoofed mail won't be rejected")
    else:
        info["dmarc"] = d
        tags = dict(t.strip().split("=", 1) for t in d.split(";") if "=" in t)
        policy = tags.get("p", "").lower()
        info["dmarc_policy"] = policy
        if policy == "none":
            issues.append("DMARC p=none — monitoring only, spoofing not blocked")
        if tags.get("pct", "100").strip() != "100":
            issues.append(f"DMARC only applies to {tags['pct']}% of mail")
        if "rua" not in tags:
            info["dmarc_note"] = "no aggregate reporting (rua)"
    info["dkim_selectors_found"] = dkim_found
    if has_mx and not dkim_found:
        info["dkim_note"] = "no DKIM found on common selectors (may use a custom one)"
    info["mta_sts"] = mta_sts
    return info, issues


@transform("Check email security", "Domain",
           "SPF, DMARC, DKIM (common selectors), MTA-STS — flags spoofing weaknesses")
def email_security(e: Entity) -> TransformResult:
    r = TransformResult()
    d = e.value
    has_mx = bool(_query(d, "MX", strict=True))
    spf = [t for t in _txt(d) if t.lower().startswith("v=spf1")]
    dmarc = _txt(f"_dmarc.{d}")
    dkim = [s for s in DKIM_SELECTORS if any("p=" in t for t in _txt(f"{s}._domainkey.{d}"))]
    mta = any(t.lower().startswith("v=stsv1") for t in _txt(f"_mta-sts.{d}"))
    info, issues = analyse_email(spf, dmarc, has_mx, dkim, mta)
    r.props.update(info)
    r.props["email_issues"] = issues
    r.props["email_grade"] = "good" if not issues else ("weak" if len(issues) == 1 else "poor")
    return r
