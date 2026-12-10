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
    w.writerow(["type", "value", "notes", "flags", "links", "properties"])
    for n in sorted(nodes, key=lambda x: (x["type"], x["value"])):
        p = dict(n.get("props") or {})
        notes = p.pop("notes", "")
        p.pop("screenshot", None)  # ~40 KB of base64 image, useless in a spreadsheet cell
        if p.pop("screenshot", None):  # don't dump the base64 image into a CSV cell
            p["screenshot"] = "(captured)"
        flags = "; ".join(str(x) for x in (p.get("takeover_risk"), *(p.get("vulns") or []),
                                         p.get("tls_error")) if x)
        w.writerow([n["type"], n["value"], notes, flags, " | ".join(links.get(n["id"], [])),
                    json.dumps(p, default=str)])
    return buf.getvalue()
