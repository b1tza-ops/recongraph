"""Timeline: every dated event in an investigation, oldest to newest.

Dates come from what ReconGraph records itself (when each entity was found) and from what transforms
bring back: domain registration (RDAP), certificate validity, historic DNS sightings, scans.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .engine import dismissed, flatten

# prop -> (kind, sentence). {v} is the entity's value. Kinds group events in the UI filter.
DATE_PROPS = {
    "found_at": ("found", "{v} added to the graph"),
    "registration": ("domain", "{v} was registered"),
    "expiration": ("domain", "{v}'s registration expires"),
    "last_changed": ("domain", "{v}'s registration was changed"),
    "reregistration": ("domain", "{v} was re-registered"),
    "transfer": ("domain", "{v} moved to a new registrar"),
    "not_before": ("certificate", "Certificate {v} was issued"),
    "not_after": ("certificate", "Certificate {v} expires"),
    "tls_expires": ("certificate", "{v}'s HTTPS certificate expires"),
    "seen": ("seen", "{v} was seen in historic DNS"),
    "scanned": ("seen", "{v} was scanned by urlscan.io"),
    "ti_first_seen": ("threat", "{v} was first reported as malicious"),
}
KINDS = {"found": "Found", "domain": "Domain registration", "certificate": "Certificates",
         "seen": "Seen elsewhere", "threat": "Threat reports"}
EXPIRY_PROPS = {"expiration", "not_after", "tls_expires"}
SOON = timedelta(days=30)

_FORMATS = ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d %b %Y")
# ISO 8601 as browsers, RDAP servers and APIs write it; normalised so Python 3.10's strict parser accepts it
_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?)(?:\.(\d+))?)?\s*(Z|[+-]\d{2}:?\d{2})?$", re.I)
RUN_GAP = timedelta(minutes=2)  # entities from the same source this close together are one event


def _iso(s: str) -> datetime | None:
    m = _ISO.match(s)
    if not m:
        return None
    day, clock, frac, tz = m.groups()
    text = day + ("T" + clock + (":00" if clock.count(":") == 1 else "") if clock else "")
    if clock and frac:
        text += "." + frac[:6].ljust(6, "0")
    if tz:
        tz = "+00:00" if tz.upper() == "Z" else (tz if ":" in tz else tz[:3] + ":" + tz[3:])
        text += tz
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def parse_date(value) -> datetime | None:
    """ISO 8601, OpenSSL's 'Jan  5 12:00:00 2026 GMT', plain dates. Always timezone-aware (UTC if unknown)."""
    if not isinstance(value, str) or not value.strip():
        return None
    s = " ".join(value.strip().split())
    dt = _iso(s)
    if dt is None:
        for fmt in _FORMATS:
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
    if dt is None or not 1980 <= dt.year <= 2200:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _found_text(by: str, what: str) -> str:
    if by == "added by you":
        return f"{what} added by you"
    if by in ("imported list", "pasted"):
        return f"{what} {'imported from a list' if by == 'imported list' else 'pasted in'}"
    return f"{what} found by {by}" if by else f"{what} added to the graph"


def events(graph: dict, now: datetime | None = None) -> list[dict]:
    """[{when, kind, text, id, type, value, upcoming, soon, expired, ids?}] sorted oldest first.

    Entities from the same source (a transform run, an imported list) that arrived within a couple of
    minutes of each other are one event, so a 1,500-subdomain result doesn't drown everything else.
    """
    now = now or datetime.now(timezone.utc)
    out, found = [], []
    for n in flatten(graph)["elements"]["nodes"]:
        d = n.get("data", {})
        if d.get("group") or not d.get("id"):
            continue
        p = d.get("props") or {}
        if dismissed(p):
            continue
        value = str(d.get("value", ""))
        for prop, (kind, sentence) in DATE_PROPS.items():
            when = parse_date(p.get(prop))
            if when is None:
                continue
            ev = {"when": when, "kind": kind, "id": d["id"], "type": d.get("type", ""), "value": value,
                  "upcoming": when > now}
            if prop == "found_at":
                ev["by"] = str(p.get("found_by") or "")
                found.append(ev)
                continue
            ev["text"] = sentence.format(v=value)
            if prop in EXPIRY_PROPS:
                ev["expired"] = when <= now
                ev["soon"] = now < when <= now + SOON
            out.append(ev)
    # group "found" events: same source, each within RUN_GAP of the previous one
    last: dict[str, dict] = {}
    for ev in sorted(found, key=lambda e: e["when"]):
        run = last.get(ev["by"])
        if run and ev["when"] - run["_end"] <= RUN_GAP:
            run["ids"].append(ev["id"])
            run["_end"] = ev["when"]
            continue
        ev["ids"], ev["_end"] = [ev["id"]], ev["when"]
        last[ev["by"]] = ev
        out.append(ev)
    for ev in out:
        if "by" in ev:
            by = ev.pop("by")
            ev.pop("_end")
            if len(ev["ids"]) > 1:
                ev["text"] = _found_text(by, f"{len(ev['ids'])} entities")
            else:
                ev["text"] = _found_text(by, ev["value"])
                del ev["ids"]
    out.sort(key=lambda e: e["when"])
    for ev in out:
        ev["when"] = ev["when"].isoformat()
    return out
