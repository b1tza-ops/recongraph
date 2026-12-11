"""Local settings (API keys, scope) stored in ~/.config/recongraph/config.json."""
import ipaddress
import json
import os
from pathlib import Path

CONFIG_PATH = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "recongraph" / "config.json"
KEYS = {"shodan": "Shodan API key", "virustotal": "VirusTotal API key",
        "securitytrails": "SecurityTrails API key",
        "github": "GitHub token (for leaked-secrets search; no scopes needed)",
        "otx": "AlienVault OTX API key (optional — raises rate limits)",
        "urlscan": "URLScan.io API key (optional — raises rate limits)",
        "abusech": "abuse.ch Auth-Key (free at auth.abuse.ch — URLhaus, ThreatFox, MalwareBazaar)",
        "abuseipdb": "AbuseIPDB API key (free at abuseipdb.com)",
        "greynoise": "GreyNoise API key (optional — works without one, at a low rate)"}


def optional(name: str) -> str:
    """Key if set, else empty string (for services that work without one)."""
    return os.environ.get(f"RECONGRAPH_{name.upper()}_KEY") or load().get(name, "")


def load() -> dict:
    try:
        return json.loads(CONFIG_PATH.read_text())
    except (OSError, ValueError):
        return {}


def save(data: dict) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: str(v).strip() for k, v in data.items() if k in KEYS}
    if "scope" in data:
        raw = data["scope"]
        items = raw if isinstance(raw, list) else str(raw).replace(",", "\n").split()
        clean["scope"] = [x.strip().lower() for x in items if x.strip() and not x.strip().startswith("#")]
    elif "scope" in load():
        clean["scope"] = load()["scope"]
    if "group_threshold" in data:
        try:
            clean["group_threshold"] = max(5, min(500, int(data["group_threshold"])))
        except (TypeError, ValueError):
            pass
    elif "group_threshold" in load():
        clean["group_threshold"] = load()["group_threshold"]
    CONFIG_PATH.write_text(json.dumps(clean, indent=2))
    try:
        CONFIG_PATH.chmod(0o600)
    except OSError:
        pass


def key(name: str) -> str:
    v = os.environ.get(f"RECONGRAPH_{name.upper()}_KEY") or load().get(name, "")
    if not v:
        raise RuntimeError(f"No {KEYS.get(name, name)} set — add it in Settings")
    return v


def has_key(name: str) -> bool:
    return bool(os.environ.get(f"RECONGRAPH_{name.upper()}_KEY") or load().get(name))


# ---------------- scope ----------------
# Active transforms (port scan, AXFR, exposed-file checks) only run against targets in scope.
# Scope entries: domains (cover all subdomains), IPs, CIDRs. Empty scope = no restriction
# (the GUI asks for confirmation instead). RECONGRAPH_SCOPE env var (comma separated) overrides.

def scope() -> list[str]:
    env = os.environ.get("RECONGRAPH_SCOPE")
    if env is not None:
        return [x.strip().lower() for x in env.split(",") if x.strip()]
    return load().get("scope", [])


def _host(etype: str, value: str) -> str:
    v = value.strip().lower()
    if etype == "URL":
        from urllib.parse import urlparse
        return (urlparse(v if "://" in v else "https://" + v).hostname or "")
    if etype == "Port":
        return v.rsplit(":", 1)[0].strip("[]")
    if etype == "Email":
        return v.split("@")[-1]
    return v


def in_scope(etype: str, value: str, entries: list[str] | None = None) -> bool:
    entries = scope() if entries is None else entries
    host = _host(etype, value)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    try:
        net_in = ipaddress.ip_network(host, strict=False) if etype == "Netblock" else None
    except ValueError:
        net_in = None
    for e in entries:
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if ip is not None and ip in net:
                return True
            if net_in is not None and net_in.version == net.version and net_in.subnet_of(net):
                return True
        elif ip is None and net_in is None and (host == e or host.endswith("." + e)):
            return True
    return False


def scope_check(etype: str, value: str) -> tuple[bool, str]:
    entries = scope()
    if not entries:
        return True, ""
    if in_scope(etype, value, entries):
        return True, ""
    return False, f"{value} is out of scope — add it in Settings → Scope to run active transforms on it"
