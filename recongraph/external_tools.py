"""Inventory and adapters for importing reports without launching external tools."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import unicodedata
from collections.abc import Callable
from concurrent.futures import CancelledError
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from ipaddress import IPv6Address
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

from . import config
from .model import Entity, TransformResult

MAX_REPORT_BYTES = 10 * 1024 * 1024
MAX_RESULTS = 10000
LAB_TARGET = "https://workstation.test"
Progress = Callable[[str, int, int], None]
Checkpoint = Callable[[], None]
ReportRow = dict | None


@dataclass(frozen=True)
class ReportFormat:
    label: str
    file_filter: str
    parse: Callable[[bytes, str, Checkpoint], list[ReportRow]]
    example: bytes


@dataclass(frozen=True)
class Tool:
    name: str
    report: ReportFormat | None = None


def _ffuf_rows(raw: bytes, target: str, checkpoint: Checkpoint) -> list[ReportRow]:
    try:
        payload = json.loads(raw)
    except (RecursionError, ValueError) as ex:
        raise ValueError("Invalid FFUF JSON report") from ex
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("Expected FFUF JSON results array")
    return payload["results"]


# Gobuster v2/v3 "dir" lines, optionally with the full URL (-e) and a redirect target:
#   /admin (Status: 301) [Size: 312] [--> http://host/admin/]
#   http://host/docs (Status: 200) [Size: 40]
# A leading "//" (authority reference to another host) is still rejected.
_GOBUSTER_LINE = re.compile(
    r"(?P<path>(?:https?://[^\s/?#\\]+)?/(?!/)[^\s]*)\s+\(Status:\s*(?P<status>[0-9]{3})\)"
    r"(?:\s+\[Size:\s*(?P<size>[0-9]+)\])?"
    r"(?:\s+\[-->\s*(?P<redirect>\S+)\])?")  # \S+ backtracks, so IPv6 "[::1]" redirects work


def _gobuster_rows(raw: bytes, target: str, checkpoint: Checkpoint) -> list[ReportRow]:
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError as ex:
        raise ValueError("Expected a UTF-8 Gobuster report") from ex
    base = urlsplit(target)
    prefix = f"{base.scheme}://{base.netloc}"
    rows: list[ReportRow] = []
    for index, line in enumerate(lines):
        if index % 128 == 0:
            checkpoint()
        line = line.strip()
        if not line:
            continue
        if len(rows) >= MAX_RESULTS:
            raise ValueError("Report exceeds result limit")
        row = None
        match = _GOBUSTER_LINE.fullmatch(line)
        if match:
            reported = match["path"]
            if not any(char in reported for char in "?#\\"):
                # full URLs (-e) keep their own origin; _normalise drops any that don't match the target
                row = {"url": reported if "://" in reported else prefix + reported, "status": int(match["status"])}
                if match["size"] is not None:
                    row["size"] = int(match["size"])
                if match["redirect"]:
                    row["redirect"] = match["redirect"]
        rows.append(row)
    return rows


_CATALOG = (
    Tool("ffuf", ReportFormat(
        "FFUF JSON", "JSON (*.json)", _ffuf_rows,
        b'{"results":[{"url":"https://workstation.test/docs","status":200},'
        b'{"url":"https://workstation.test/admin","status":403}]}',
    )),
    Tool("gobuster", ReportFormat(
        "Gobuster directory text", "Text (*.txt);;All files (*)", _gobuster_rows,
        b"/docs (Status: 200) [Size: 40]\n/admin (Status: 403)\n",
    )),
    Tool("nmap"),
    Tool("whatweb"),
    Tool("testssl.sh"),
    Tool("trivy"),
    Tool("gitleaks"),
)
CATALOG = MappingProxyType({tool.name: tool for tool in _CATALOG})
TOOLS = tuple(CATALOG)


def installed_tools() -> dict[str, bool]:
    """Report availability without executing any external binary."""
    return {name: shutil.which(name) is not None for name in TOOLS}


def tool_inventory() -> list[dict]:
    """Describe capabilities separately from whether a binary is on PATH."""
    return [
        {"name": name, "installed": installed,
         "report_format": CATALOG[name].report.label if CATALOG[name].report else None}
        for name, installed in installed_tools().items()
    ]


def _format(source: str) -> ReportFormat:
    tool = CATALOG.get(source)
    if tool is None or tool.report is None:
        raise ValueError("Unsupported report format")
    return tool.report


_AUTHORITY = re.compile(r"(?:\[[^\[\]]+\]|[^:\[\]]+)(?::[0-9]+)?")


def _origin(value: str) -> tuple[str, str, int]:
    if not isinstance(value, str) or any(
            char.isspace() or unicodedata.category(char) in ("Cc", "Cs") for char in value):
        raise ValueError("Invalid URL")
    u = urlsplit(value)
    if u.scheme not in ("http", "https") or not u.hostname or u.username is not None or u.password is not None:
        raise ValueError("Expected HTTP(S) URL without credentials")
    if not _AUTHORITY.fullmatch(u.netloc) or u.port == 0 or any(char in value for char in "?#\\"):
        raise ValueError("Invalid authority, query, fragment or backslash in URL")
    host = u.hostname.rstrip(".")
    if not host:
        raise ValueError("Expected a URL with a host")
    if u.netloc.startswith("["):
        host = IPv6Address(host).compressed
    return u.scheme, host, u.port or (443 if u.scheme == "https" else 80)


def _in_scope(url: str, canon: str, scope: list[str]) -> bool:
    return config.in_scope("URL", url, scope) or (url != canon and config.in_scope("URL", canon, scope))


def _read_report(path: str | Path) -> bytes:
    def open_report(name, flags):
        return os.open(name, flags | getattr(os, "O_NONBLOCK", 0))

    with open(path, "rb", opener=open_report) as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Expected a regular report file")
        raw = handle.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("Report exceeds size limit")
    return raw


MAX_EXTRA_TEXT = 2048


def _clean_text(value) -> str | None:
    """Optional report text (redirect target, content type): kept only if short and free of control chars."""
    if not isinstance(value, str) or not value or len(value) > MAX_EXTRA_TEXT:
        return None
    if any(unicodedata.category(char) in ("Cc", "Cs") for char in value):
        return None
    return value


def _extras(row: dict) -> dict:
    """Response details both tools report (ffuf: length/redirectlocation/content-type; Gobuster: size/redirect)."""
    out = {}
    size = row.get("size", row.get("length"))
    if type(size) is int and 0 <= size <= 2**40:
        out["response_size"] = size
    redirect = _clean_text(row.get("redirect", row.get("redirectlocation")))
    if redirect:
        out["redirect"] = redirect
    content_type = _clean_text(row.get("content-type"))
    if content_type and len(content_type) <= 200:
        out["content_type"] = content_type
    return out


def _normalise(rows, target, source, origin, scope, update):
    if len(rows) > MAX_RESULTS:
        raise ValueError("Report exceeds result limit")
    result = TransformResult()
    skipped = 0
    duplicates = 0
    seen = {Entity("URL", target).id}
    update("Validating observations", 0, len(rows))
    for index, row in enumerate(rows, start=1):
        entity = None
        if isinstance(row, dict):
            url, status = row.get("url"), row.get("status")
            try:
                if type(status) is int and 100 <= status <= 599 and _origin(url) == origin:
                    candidate = Entity("URL", url)
                    if _in_scope(url, candidate.value, scope):
                        entity = candidate
            except (ValueError, TypeError):
                pass  # invalid observations do not abort the rest of the report
        if entity is None:
            skipped += 1
        else:
            identity = entity.id
            if identity in seen:
                duplicates += 1
            else:
                seen.add(identity)
                result.add("URL", entity.value, f"observed in {source.upper()} report",
                           external_source=source, http_status=status, verification="unverified", **_extras(row))
        if index % 128 == 0 or index == len(rows):
            update("Validating observations", index, len(rows))
    result.props["external_import"] = {
        "source": source, "accepted": len(result.children), "skipped": skipped,
        "duplicates": duplicates, "imported_at": datetime.now(timezone.utc).isoformat(),
    }
    return result


def _import(source, read, target, scope, progress, cancelled):
    def checkpoint():
        if cancelled and cancelled():
            raise CancelledError()

    def update(stage, done=0, total=0):
        if progress:
            progress(stage, done, total)
        checkpoint()

    adapter = _format(source)
    origin = _origin(target)
    if not scope or not _in_scope(target, Entity("URL", target).value, scope):
        raise ValueError("An explicit matching scope is required")
    update("Reading report")
    raw = read()
    update("Parsing report")
    rows = adapter.parse(raw, target, checkpoint)
    return _normalise(rows, target, source, origin, scope, update)


def import_report(source: str, path: str | Path, target: str, *, progress: Progress | None = None,
                  cancelled: Callable[[], bool] | None = None) -> TransformResult:
    """Read and validate a report. Cancellation leaves the graph and history untouched."""
    return _import(source, lambda: _read_report(path), target, config.scope(), progress, cancelled)


def import_ffuf(path: str | Path, target: str) -> TransformResult:
    return import_report("ffuf", path, target)


def import_gobuster(path: str | Path, target: str) -> TransformResult:
    return import_report("gobuster", path, target)


REPORT_ADAPTERS = MappingProxyType({
    name: partial(import_report, name) for name, tool in CATALOG.items() if tool.report is not None
})


def replay_lab(source: str) -> TransformResult:
    """Run an adapter against a bundled fixture with a fixed synthetic scope."""
    return _import(source, lambda: _format(source).example, LAB_TARGET, ["workstation.test"], None, None)


def apply_import(graph, target: str, result: TransformResult) -> str:
    """Attach observations to the existing ReconGraph graph model."""
    root = graph.add("URL", target, result.props)
    for child, label in result.children:
        node = graph.add(child.type, child.value, child.props)
        graph.link(root, node, label)
    return root
