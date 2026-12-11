"""CSV export shared by the app and the CLI (no Qt imports)."""
import csv
import io
import json


def graph_to_csv(graph: dict) -> str:
    from .engine import flatten
    graph = flatten(graph)  # include entities hidden inside collapsed "+N" groups
    nodes = [n["data"] for n in graph.get("elements", {}).get("nodes", [])]
    edges = [e["data"] for e in graph.get("elements", {}).get("edges", [])]
    by_id = {n["id"]: n["value"] for n in nodes}
    links: dict[str, list[str]] = {}
    for e in edges:
        links.setdefault(e["source"], []).append(f'{e["label"]}:{by_id.get(e["target"], "")}')
        links.setdefault(e["target"], []).append(f'{by_id.get(e["source"], "")}:{e["label"]}')
    buf = io.StringIO()
    w = csv.writer(buf)
    from .engine import flag_reasons, is_flagged, tags_of
    w.writerow(["type", "value", "tags", "notes", "flags", "links", "properties"])
    for n in sorted(nodes, key=lambda x: (x["type"], x["value"])):
        p = dict(n.get("props") or {})
        notes = p.pop("notes", "")
        tags = tags_of(p)
        p.pop("tags", None)
        if p.pop("screenshot", None):  # ~40 KB of base64 image, useless in a spreadsheet cell
            p["screenshot"] = "(captured)"
        flags = "; ".join(flag_reasons(p)) if is_flagged({**p, "tags": tags}) else ""  # every finding type
        w.writerow([n["type"], n["value"], ", ".join(tags), notes, flags, " | ".join(links.get(n["id"], [])),
                    json.dumps(p, default=str)])
    return buf.getvalue()
