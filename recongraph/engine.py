"""Headless investigation engine: graph model, machines and diff — used by the CLI.
Graphs are saved in the same JSON format as the desktop app, so either can open the other's files."""
from __future__ import annotations

import json
from datetime import datetime, timezone
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable

from . import cache
from . import transforms  # noqa: F401  (registers transforms)
from .model import Entity, run_transform, transforms_for


FALSE_POSITIVE = "false positive"


def tags_of(p: dict) -> list[str]:
    t = p.get("tags") if isinstance(p, dict) else None
    return [x for x in t if isinstance(x, str)] if isinstance(t, list) else []


def dismissed(p: dict) -> bool:
    """Tagged 'false positive' by the user: not a finding anywhere (flag, report, dashboard, monitor)."""
    return FALSE_POSITIVE in tags_of(p)


def is_flagged(p: dict) -> bool:
    """Same rule as the GUI's red border."""
    if dismissed(p):
        return False
    return bool(p.get("vulns") or p.get("tls_error") or (p.get("vt_malicious") or 0) > 0
                or p.get("takeover_risk") or p.get("email_grade") == "poor" or p.get("axfr_vulnerable")
                or p.get("exposed_files") or p.get("exposure") or p.get("phishing_risk")
                or p.get("risky_ports") or p.get("leak") or p.get("ti_malicious"))


def threat_summary(p: dict) -> str:
    """'known malicious (Mirai) — URLhaus: …; ThreatFox: …' from a threat-intel check."""
    bad = [h for h in p.get("ti_hits") or [] if h.get("verdict") == "malicious"]
    fam = f" ({p['ti_family']})" if p.get("ti_family") else ""
    return f"known malicious{fam} — " + "; ".join(f"{h['source']}: {h['detail']}" for h in bad[:3])


def flag_reasons(p: dict) -> list[str]:
    out = []
    if p.get("takeover_risk"):
        out.append(f"takeover: {p['takeover_risk']}")
    if p.get("axfr_vulnerable"):
        out.append("zone transfer allowed")
    for f in p.get("exposed_files") or []:
        out.append(f"exposed {f['path']} [{f['severity']}]: {f['finding']}")
    if p.get("exposure"):
        out.append(p["exposure"])
    if p.get("risky_ports"):
        out.append("risky ports open: " + ", ".join(map(str, p["risky_ports"])))
    if p.get("phishing_risk"):
        out.append(p["phishing_risk"])
    if p.get("leak"):
        out.append(f"[{p.get('severity', '?')}] {p['leak']} — {p.get('url', '')}")
    if p.get("vulns"):
        out.append("CVEs: " + ", ".join(p["vulns"][:8]) + ("…" if len(p["vulns"]) > 8 else ""))
    if p.get("ti_malicious"):
        out.append(threat_summary(p))
    if p.get("tls_error"):
        out.append(f"TLS: {p['tls_error']}")
    if (p.get("vt_malicious") or 0) > 0:
        out.append(f"VirusTotal: {p['vt_malicious']} detections")
    if p.get("email_grade") == "poor":
        out.append("email security poor: " + "; ".join(p.get("email_issues") or []))
    return out


def flatten(graph: dict) -> dict:
    """Unpacks the app's collapsed "+N" group nodes into their member nodes and edges, so every consumer
    (report, CSV, CLI, monitor, diff) sees the real entities. Saved files keep their groups."""
    els = graph.get("elements", {})
    nodes, member_edges, group_ids = [], [], set()
    for n in els.get("nodes", []):
        d = n.get("data", {})
        if d.get("group"):
            group_ids.add(d.get("id"))
            for m in d.get("members", []):
                nodes.append(m["node"])
                member_edges.extend(m.get("edges", []))
        else:
            nodes.append(n)
    edges, seen = [], set()
    for e in els.get("edges", []) + member_edges:
        d = e.get("data", {})
        if d.get("source") in group_ids or d.get("target") in group_ids or d.get("id") in seen:
            continue  # edges to a group node are display-only; member edges carry the real links
        seen.add(d.get("id"))
        edges.append(e)
    return {**graph, "elements": {"nodes": nodes, "edges": edges}}


class Graph:
    def __init__(self):
        self.nodes: dict[str, dict] = {}
        self.edges: dict[str, dict] = {}
        self._lock = threading.Lock()
        self.notes = ""  # the project's case notes, carried through load/save

    # ---- building ----
    def add(self, etype: str, value: str, props: dict | None = None) -> str:
        ent = Entity(etype, value, props or {})
        with self._lock:
            n = self.nodes.get(ent.id)
            if n is None:
                self.nodes[ent.id] = {"id": ent.id, "type": etype, "value": ent.value, "label": ent.value,
                                      "props": dict(props or {})}
            elif props:
                n["props"].update(props)
        return ent.id

    def link(self, src: str, tgt: str, label: str) -> None:
        eid = f"{src}->{tgt}:{label}"
        with self._lock:
            if eid not in self.edges and src != tgt:
                self.edges[eid] = {"id": eid, "source": src, "target": tgt, "label": label}

    def children(self, nid: str, etype: str | None = None) -> list[dict]:
        ids = [e["target"] for e in self.edges.values() if e["source"] == nid]
        return [self.nodes[i] for i in ids if i in self.nodes and (etype is None or self.nodes[i]["type"] == etype)]

    # ---- io (Cytoscape-compatible) ----
    def to_json(self) -> dict:
        for n in self.nodes.values():
            n["flag"] = is_flagged(n["props"])
        out = {"app": "ReconGraph", "version": 2, "elements": {
            "nodes": [{"group": "nodes", "data": n} for n in self.nodes.values()],
            "edges": [{"group": "edges", "data": e} for e in self.edges.values()]}}
        if self.notes:
            out["notes"] = self.notes
        return out

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_json(), indent=1, default=str), encoding="utf-8")

    @classmethod
    def load(cls, path_or_dict) -> "Graph":
        g = cls()
        data = path_or_dict if isinstance(path_or_dict, dict) else json.loads(Path(path_or_dict).read_text("utf-8"))
        if isinstance(data.get("notes"), str):
            g.notes = data["notes"]
        data = flatten(data)
        for n in data.get("elements", {}).get("nodes", []):
            d = n["data"]
            g.nodes[d["id"]] = {"id": d["id"], "type": d["type"], "value": d["value"],
                                "label": d.get("label", d["value"]), "props": d.get("props") or {}}
        for e in data.get("elements", {}).get("edges", []):
            d = e["data"]
            g.edges[d["id"]] = {k: d[k] for k in ("id", "source", "target", "label") if k in d}
        return g


class Engine:
    def __init__(self, graph: Graph | None = None, workers: int = 8, use_cache: bool = True,
                 on_event: Callable[[str, str], None] | None = None):
        self.g = graph or Graph()
        self.pool = ThreadPoolExecutor(max_workers=workers)
        self.use_cache = use_cache
        self.on_event = on_event or (lambda level, msg: None)
        self.errors: list[str] = []

    def run(self, nid: str, name: str) -> list[str]:
        """Runs one transform on a node; returns ids of *new* nodes."""
        n = self.g.nodes[nid]
        try:
            hit = cache.get(n["type"], n["value"], name) if self.use_cache else None
            if hit:
                data = hit[0]
            else:
                res = run_transform(name, Entity(n["type"], n["value"], n["props"]))
                data = {"props": res.props, "links": res.links, "children": [
                    {"entity": c.to_dict(), "label": lbl} for c, lbl in res.children]}
                cache.put(n["type"], n["value"], name, data)
        except Exception as ex:
            msg = f"{name} on {n['value']}: {type(ex).__name__}: {ex}"
            self.errors.append(msg)
            self.on_event("error", msg)
            return []
        n["props"].update(data.get("props") or {})
        new = []
        for c in data.get("children", []):
            ent = c["entity"]
            existed = ent["id"] in self.g.nodes
            cid = self.g.add(ent["type"], ent["value"], ent.get("props"))
            if not existed:  # provenance, same fields the desktop app records
                self.g.nodes[cid]["props"].setdefault("found_by", f"{name} on {n['value']}")
                self.g.nodes[cid]["props"].setdefault("found_at", datetime.now(timezone.utc).isoformat())
            if c["label"] is not None:
                self.g.link(nid, cid, c["label"])
            if not existed:
                new.append(cid)
        for src, tgt, label in data.get("links", []):
            if src in self.g.nodes and tgt in self.g.nodes:
                self.g.link(src, tgt, label)
        self.on_event("ok", f"{name} on {n['value']}: {len(data.get('children', []))} result(s)")
        return new

    def run_many(self, jobs: list[tuple[str, str]]) -> None:
        list(self.pool.map(lambda j: self.run(*j), jobs))

    # ---- machines: generic runner for MACHINE_SPECS (the GUI runs the same specs) ----
    def select(self, sel, root: str, named: dict[str, list[str]]) -> list[str]:
        if sel == "root":
            return [root]
        base = self.g.nodes[root]["value"].lower()
        out: list[str] = []
        for src in sel.get("from", ["root"]):
            for nid in ([root] if src == "root" else named.get(src, [])):
                for c in self.g.children(nid, sel.get("type")):
                    if sel.get("sub") and not c["value"].lower().endswith("." + base):
                        continue
                    if c["id"] not in out:
                        out.append(c["id"])
        return out[: sel.get("limit", 10_000)]

    def run_spec(self, spec: dict, root: str) -> None:
        named: dict[str, list[str]] = {}
        for step in spec["steps"]:
            if "if_empty" in step and self.select(step["if_empty"], root, named):
                continue
            targets = self.select(step["on"], root, named)
            if "as" in step:
                named[step["as"]] = targets
            self.run_many([(t, name) for t in targets for name in step["run"]])

    def all_free(self, nid: str) -> None:
        n = self.g.nodes[nid]
        from . import config
        self.run_many([(nid, t.name) for t in transforms_for(n["type"])
                       if (not t.needs_key or config.has_key(t.needs_key)) and not t.active])


# One definition per machine, used by the CLI and (via the bridge) by the GUI.
#   on:       "root" or {"from": [names|"root"], "type": T, "sub": only subdomains of root, "limit": N}
#   run:      transforms to run on every selected node (in parallel)
#   as:       remember the selected nodes under this name for later steps
#   if_empty: only run this step when that selector finds nothing
SUBS = {"from": ["root"], "type": "Domain", "sub": True}
MACHINE_SPECS: dict[str, dict] = {
    "footprint": {"type": "Domain", "label": "Footprint (DNS, WHOIS, subdomains → IPs → ASNs)", "steps": [
        {"on": "root", "run": ["To IP addresses", "To mail servers (MX)", "To name servers (NS)",
                               "To TXT / SPF records", "To WHOIS (RDAP)", "To subdomains (cert logs)",
                               "To TLS certificate"]},
        {"on": {**SUBS, "limit": 60}, "as": "subs", "run": ["To IP addresses"]},
        {"on": {"from": ["root", "subs"], "type": "IP", "limit": 40}, "run": ["To ASN & location"]}]},
    "security": {"type": "Domain", "label": "Security sweep (email security + takeover check on all subdomains)",
                 "steps": [
        {"on": "root", "if_empty": SUBS, "run": ["To subdomains (cert logs)"]},
        {"on": "root", "run": ["Check email security", "Check subdomain takeover"]},
        {"on": {**SUBS, "limit": 80}, "run": ["Check subdomain takeover"]}]},
    "lookalikes": {"type": "Domain", "label": "Lookalike domains", "steps": [
        {"on": "root", "run": ["To lookalike domains"]}]},
    "ip": {"type": "IP", "label": "IP profile (PTR, ASN, ports, WHOIS)", "steps": [
        {"on": "root", "run": ["To reverse DNS (PTR)", "To ASN & location", "To open ports (Shodan InternetDB)",
                               "To WHOIS (RDAP)"]}]},
    "portscan": {"type": "IP", "label": "Port scan ⚡", "active": True, "steps": [
        {"on": "root", "run": ["Scan ports (TCP, top 75) ⚡"]}]},
    "site": {"type": "URL", "label": "Website profile (headers, tech, cert, emails, links, robots)", "steps": [
        {"on": "root", "run": ["To HTTP headers", "To technologies", "To TLS certificate", "To emails on page",
                               "To linked domains", "To robots.txt / security.txt"]}]},
    "exposure": {"type": "URL", "label": "Exposure check ⚡ (sensitive files + robots)", "active": True, "steps": [
        {"on": "root", "run": ["Check exposed files ⚡", "To robots.txt / security.txt"]}]},
}
# machines the GUI offers in menus (the single-transform ones are already in the transform list)
GUI_MACHINES = ["footprint", "security", "ip", "site"]


def _machine(name):
    return lambda eng, nid: eng.run_spec(MACHINE_SPECS[name], nid)


MACHINES = {k: (v["type"], _machine(k)) for k, v in MACHINE_SPECS.items()}


def validate_specs() -> list[str]:
    """Every transform a machine names must exist — catches typos/renames."""
    from .model import REGISTRY
    problems = []
    for mname, spec in MACHINE_SPECS.items():
        for i, step in enumerate(spec["steps"]):
            on = step["on"]
            etype = spec["type"] if on == "root" else on.get("type")
            for t in step["run"]:
                if (etype, t) not in REGISTRY:
                    problems.append(f"{mname} step {i + 1}: no transform '{t}' for {etype}")
    return problems


def diff(old: Graph, new: Graph) -> dict:
    added = [n for i, n in new.nodes.items() if i not in old.nodes]
    gone = [n for i, n in old.nodes.items() if i not in new.nodes]
    newly_flagged = [n for i, n in new.nodes.items()
                     if is_flagged(n["props"]) and (i not in old.nodes or not is_flagged(old.nodes[i]["props"]))]
    new_ports = [n for n in added if n["type"] == "Port"]
    return {"added": added, "gone": gone, "newly_flagged": newly_flagged, "new_ports": new_ports}
