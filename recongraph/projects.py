"""Summaries of saved projects for the home screen."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .engine import flatten, is_flagged

MAX_FILE = 60 * 1024 * 1024  # don't parse giant files just to draw a card


def summary(path: Path) -> dict:
    """{path, name, folder, modified, size, entities, links, flagged, targets, notes, error}"""
    out = {"path": str(path), "name": path.name, "folder": path.parent.name, "error": ""}
    try:
        st = path.stat()
        out["modified"] = datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()
        out["size"] = st.st_size
        if st.st_size > MAX_FILE:
            out["error"] = "too large to preview"
            return out
        g = json.loads(path.read_text(encoding="utf-8"))
        flat = flatten(g)["elements"]
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as ex:
        out["error"] = "can't read this file" if not isinstance(ex, OSError) else (ex.strerror or str(ex))
        return out
    nodes = [n.get("data", {}) for n in flat.get("nodes", []) if isinstance(n, dict)]
    edges = [e.get("data", {}) for e in flat.get("edges", []) if isinstance(e, dict)]
    has_parent = {e.get("target") for e in edges}
    out["entities"] = len(nodes)
    out["links"] = len(edges)
    out["flagged"] = sum(1 for d in nodes if is_flagged(d.get("props") or {}))
    # the targets: what the investigation started from (nothing points at them)
    roots = [d for d in nodes if d.get("id") not in has_parent and d.get("value")]
    out["targets"] = [str(d["value"]) for d in roots[:3]]
    out["more_targets"] = max(0, len(roots) - 3)
    notes = g.get("notes") if isinstance(g, dict) else ""
    out["notes"] = " ".join(notes.split())[:160] if isinstance(notes, str) else ""
    return out
