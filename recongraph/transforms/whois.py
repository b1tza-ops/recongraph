"""WHOIS via RDAP (structured JSON, no API key) for domains and IPs."""
from ..model import Entity, TransformResult, transform
from .common import NotFound, get_json


def _vcard_field(entity: dict, key: str) -> str:
    try:
        for item in entity["vcardArray"][1]:
            if item[0] == key:
                v = item[3]
                return v if isinstance(v, str) else " ".join(map(str, v))
    except (KeyError, IndexError, TypeError):
        pass
    return ""


def parse_rdap(data: dict, r: TransformResult) -> None:
    for ev in data.get("events", []):
        action, date = ev.get("eventAction"), ev.get("eventDate")
        if action and date:
            r.props[action.replace(" ", "_")] = date
    if data.get("status"):
        r.props["status"] = data["status"]
    for key in ("handle", "name", "startAddress", "endAddress", "country"):
        if data.get(key):
            r.props[f"rdap_{key}"] = data[key]

    for ent in data.get("entities", []):
        roles = ent.get("roles", [])
        name = _vcard_field(ent, "fn") or _vcard_field(ent, "org")
        email = _vcard_field(ent, "email")
        if "registrar" in roles and name:
            r.add("Registrar", name, "registrar", iana_id=next(
                (p.get("identifier") for p in ent.get("publicIds", [])), None))
        elif name and not any(w in name.lower() for w in ("redacted", "privacy", "withheld")):
            r.add("Organization", name, "/".join(roles) or "contact")
        if email and "redacted" not in email.lower():
            r.add("Email", email, "/".join(roles) or "contact")

    for ns in data.get("nameservers", []):
        if ns.get("ldhName"):
            r.add("Domain", ns["ldhName"].lower().rstrip("."), "NS", role="name server")


@transform("To WHOIS (RDAP)", "Domain", "Registrar, key dates, nameservers, public contacts")
def domain_whois(e: Entity) -> TransformResult:
    r = TransformResult()
    try:
        data = get_json(f"https://rdap.org/domain/{e.value}")
    except NotFound:
        raise RuntimeError(f"{e.value} is not registered (registry has no record)") from None
    parse_rdap(data, r)
    return r


@transform("To WHOIS (RDAP)", "IP", "Netblock owner and allocation range")
def ip_whois(e: Entity) -> TransformResult:
    r = TransformResult()
    parse_rdap(get_json(f"https://rdap.org/ip/{e.value}"), r)
    return r
