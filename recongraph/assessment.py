"""Defensive triage of saved graph evidence and an aggregate-only AI briefing."""
from __future__ import annotations

import json
from dataclasses import dataclass

from .engine import flatten


@dataclass(frozen=True)
class FindingCategory:
    id: str
    title: str
    remediation: str
    properties: tuple[str, ...]

    def matches(self, props: dict) -> bool:
        if self.id == "reputation":
            detections = props.get("vt_malicious")
            return type(detections) is int and detections > 0
        if self.id == "mail_security" and props.get("email_grade") in ("weak", "poor"):
            return True
        return any(props.get(key) for key in self.properties)


CATEGORIES = (
    FindingCategory("leaked_secret", "Possible credential exposure",
                    "Revoke or rotate affected credentials. Review access logs and remove public copies.", ("leak",)),
    FindingCategory("public_file", "Reported public files",
                    "Remove sensitive files from public paths, restrict access, and review historical requests.",
                    ("exposed_files", "exposure")),
    FindingCategory("dangling_dns", "Possible dangling DNS records",
                    "Check service ownership and remove DNS records that point to decommissioned resources.",
                    ("takeover_risk",)),
    FindingCategory("known_cve", "Reported CVE associations",
                    "Confirm installed versions and vendor guidance, then apply the relevant updates.",
                    ("vulns",)),
    FindingCategory("exposed_service", "Reported risky services",
                    "Review whether these services need public access and restrict access where possible.",
                    ("risky_ports",)),
    FindingCategory("zone_transfer", "Reported unrestricted DNS zone transfer",
                    "Review authoritative DNS settings and restrict zone transfers to approved secondary servers.",
                    ("axfr_vulnerable",)),
    FindingCategory("tls", "TLS issues",
                    "Review certificate names, expiry, and trust chain. Correct certificate or proxy configuration.",
                    ("tls_error",)),
    FindingCategory("mail_security", "Mail authentication issues",
                    "Review SPF, DKIM, and DMARC alignment with your mail administrators, then tighten policy gradually.",
                    ("email_issues",)),
    FindingCategory("security_headers", "Missing HTTP security headers",
                    "Review which headers apply to each app and stage policy changes before enforcing them.",
                    ("missing_security_headers",)),
    FindingCategory("lookalike", "Potential domain impersonation",
                    "Review the indicators internally and coordinate monitoring or takedown through your abuse process.",
                    ("phishing_risk",)),
    FindingCategory("reputation", "Third-party reputation detections",
                    "Review the source and freshness of the detections, then corroborate them with internal telemetry.",
                    ()),
)


def summarize(graph: dict) -> dict:
    """Count affected entities per category and imported HTTP observations separately."""
    nodes = {node["data"]["id"]: node["data"] for node in flatten(graph)["elements"]["nodes"]}
    affected = dict.fromkeys((category.id for category in CATEGORIES), 0)
    unverified = 0
    from .engine import dismissed
    for node in nodes.values():
        props = node.get("props") or {}
        if dismissed(props):  # marked false positive: not counted as a finding
            continue
        if props.get("external_source") and props.get("verification") == "unverified":
            unverified += 1
        for category in CATEGORIES:
            if category.matches(props):
                affected[category.id] += 1
    return {
        "entities": len(nodes),
        "unverified_observations": unverified,
        "categories": [
            {"id": c.id, "title": c.title, "affected_entities": affected[c.id], "remediation": c.remediation}
            for c in CATEGORIES if affected[c.id]
        ],
    }


def analysis_brief(summary: dict) -> str:
    """Compose text for manual review using known category identifiers and counters only."""
    counts = {row["id"]: row["affected_entities"] for row in summary["categories"]}
    evidence = {
        "unverified_observations": summary["unverified_observations"],
        "affected_entities_by_category": [
            {"category": c.title, "count": counts[c.id]} for c in CATEGORIES if c.id in counts
        ],
    }
    return (
        "Help an asset owner triage these aggregate ReconGraph observations. Suggest defensive "
        "remediation, owners, and ways to verify completed fixes using internal configuration or logs. "
        "Explain what evidence is missing. Treat unverified HTTP observations and third-party "
        "indicators as leads, and avoid claiming a vulnerability is confirmed. A graph entity may "
        "appear in multiple categories.\n\n" + json.dumps(evidence, indent=2)
    )
