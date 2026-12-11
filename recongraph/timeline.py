"""Timeline: every dated event in an investigation, oldest to newest.

Dates come from what ReconGraph records itself (when each entity was found) and from what transforms
bring back: domain registration (RDAP), certificate validity, historic DNS sightings, scans.
"""
from __future__ import annotations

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
}
KINDS = {"found": "Found by you", "domain": "Domain registration", "certificate": "Certificates",
         "seen": "Seen elsewhere"}
EXPIRY_PROPS = {"expiration", "not_after", "tls_expires"}
SOON = timedelta(days=30)

_FORMATS = ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d %b %Y")


def parse_date(value) -> datetime | None:
    """ISO 8601, OpenSSL's 'Jan  5 12:00:00 2026 GMT', plain dates. Always timezone-aware (UTC if unknown)."""
    if not isinstance(value, str) or not value.strip():
        return None
    s = " ".join(value.strip().split())
    dt = None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        for fmt in _FORMATS:
            try:
                dt = datetime.strptime(s, fmt)
                break
            except ValueError:
                continue
    if dt is None or not 1980 <= dt.year <= 2200:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def events(graph: dict, now: datetime | None = None) -> list[dict]:
    """[{when, kind, text, id, type, value, upcoming, soon, expired}] sorted oldest first.

    "found" events from a single transform run are collapsed into one line so a 1,500-subdomain
    result doesn't drown everything else.
    """
    now = now or datetime.now(timezone.utc)
    out, found_runs = [], {}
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
            if prop == "found_at":
                by = str(p.get("found_by") or "")
                key = (by.split(" on ", 1)[0], when.replace(second=0, microsecond=0)) if " on " in by else None
                if key:  # one line per transform run
                    run = found_runs.get(key)
                    if run:
                        run["ids"].append(d["id"])
                        continue
                    found_runs[key] = run = {"ids": [d["id"]], "by": by}
                text = f"{value} found by {by}" if by else sentence.format(v=value)
            else:
                text = sentence.format(v=value)
            ev = {"when": when.isoformat(), "kind": kind, "text": text, "id": d["id"],
                  "type": d.get("type", ""), "value": value, "upcoming": when > now}
            if prop in EXPIRY_PROPS:
                ev["expired"] = when <= now
                ev["soon"] = now < when <= now + SOON
            if prop == "found_at" and key:
                ev["_run"] = key
            out.append(ev)
    for ev in out:  # fill in collapsed runs
        key = ev.pop("_run", None)
        if key and len(found_runs[key]["ids"]) > 1:
            run = found_runs[key]
            ev["ids"] = run["ids"]
            ev["text"] = f"{len(run['ids'])} entities found by {run['by']}"
    out.sort(key=lambda e: e["when"])
    return out
