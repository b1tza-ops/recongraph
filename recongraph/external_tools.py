"""Offline external-tool inventory and FFUF report import.

This module never launches a scan or makes network requests.
"""
from __future__ import annotations

import json
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import config
from .model import Entity, TransformResult

TOOLS = ("ffuf", "gobuster", "nmap", "whatweb", "testssl.sh", "trivy", "gitleaks")
MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_RESULTS = 10000


def installed_tools() -> dict[str, bool]:
    """Report availability without executing any external binary."""
    return {name: shutil.which(name) is not None for name in TOOLS}


def _origin(value: str) -> tuple[str, str, int]:
    if not isinstance(value, str) or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid URL")
    u = urlsplit(value)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise ValueError("Expected HTTP(S) URL without credentials")
    if u.port == 0 or u.query or u.fragment or "\\" in value:
        raise ValueError("Query, fragment and backslash are not accepted")
    return u.scheme, u.hostname.lower().rstrip("."), u.port or (443 if u.scheme == "https" else 80)


def import_ffuf(path: str | Path, target: str) -> TransformResult:
    """Convert an existing FFUF JSON report to scoped URL observations."""
    origin = _origin(target)
    scope = config.scope()
    if not scope or not config.in_scope("URL", target, scope):
        raise ValueError("An explicit matching scope is required")
    source = Path(path)
    if not stat.S_ISREG(source.stat().st_mode):
        raise ValueError("Expected a regular report file")
    with source.open("rb") as handle:
        raw = handle.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("Report exceeds size limit")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("Expected FFUF JSON results array")
    rows = payload["results"]
    if len(rows) > MAX_RESULTS:
        raise ValueError("Report exceeds result limit")
    result = TransformResult()
    skipped = 0
    duplicates = 0
    seen = {Entity("URL", target).id}
    for row in rows:
        if not isinstance(row, dict):
            skipped += 1
            continue
        url = row.get("url")
        status = row.get("status")
        try:
            valid = (_origin(url) == origin and config.in_scope("URL", url, scope)
                     and type(status) is int and 100 <= status <= 599)
        except (ValueError, TypeError):
            valid = False
        if not valid:
            skipped += 1
            continue
        identity = Entity("URL", url).id
        if identity in seen:
            duplicates += 1
            continue
        seen.add(identity)
        result.add("URL", url, "observed in FFUF report",
                   external_source="ffuf", http_status=status, verification="unverified")
    result.props["external_import"] = {"source": "ffuf", "accepted": len(result.children),
                                       "skipped": skipped, "duplicates": duplicates,
                                       "imported_at": datetime.now(timezone.utc).isoformat()}
    return result


def apply_import(graph, target: str, result: TransformResult) -> str:
    """Attach observations to the existing ReconGraph graph model."""
    root = graph.add("URL", target, result.props)
    for child, label in result.children:
        node = graph.add(child.type, child.value, child.props)
        graph.link(root, node, label)
    return root
