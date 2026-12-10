"""Inventory and adapters for importing reports without launching external tools."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
from collections.abc import Callable
from concurrent.futures import CancelledError
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urljoin, urlsplit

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


_GOBUSTER_LINE = re.compile(r"(/[^\s]*)\s+\(Status:\s*([0-9]{3})\)(?:\s+\[Size:\s*[0-9]+\])?")


def _gobuster_rows(raw: bytes, target: str, checkpoint: Checkpoint) -> list[ReportRow]:
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError as ex:
        raise ValueError("Expected a UTF-8 Gobuster report") from ex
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
            reported_path, status = match.groups()
            if not any(char in reported_path for char in "?#\\"):
                try:
                    row = {"url": urljoin(target, reported_path), "status": int(status)}
                except ValueError:
                    pass  # malformed URL in an otherwise recognisable record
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


def _origin(value: str) -> tuple[str, str, int]:
    if not isinstance(value, str) or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid URL")
    u = urlsplit(value)
    if u.scheme not in ("http", "https") or not u.hostname or u.username is not None or u.password is not None:
        raise ValueError("Expected HTTP(S) URL without credentials")
    if u.port == 0 or any(char in value for char in "?#\\"):
        raise ValueError("Query, fragment and backslash are not accepted")
    return u.scheme, u.hostname.lower().rstrip("."), u.port or (443 if u.scheme == "https" else 80)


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


def _normalise(rows, target, source, origin, scope, update):
    if len(rows) > MAX_RESULTS:
        raise ValueError("Report exceeds result limit")
    result = TransformResult()
    skipped = 0
    duplicates = 0
    seen = {Entity("URL", target).id}
    update("Validating observations", 0, len(rows))
    for index, row in enumerate(rows, start=1):
        if isinstance(row, dict):
            url, status = row.get("url"), row.get("status")
            try:
                valid = (_origin(url) == origin and config.in_scope("URL", url, scope)
                         and type(status) is int and 100 <= status <= 599)
            except (ValueError, TypeError):
                valid = False
        else:
            valid = False
        if not valid:
            skipped += 1
        else:
            identity = Entity("URL", url).id
            if identity in seen:
                duplicates += 1
            else:
                seen.add(identity)
                result.add("URL", url, f"observed in {source.upper()} report",
                           external_source=source, http_status=status, verification="unverified")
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
    if not scope or not config.in_scope("URL", target, scope):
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
