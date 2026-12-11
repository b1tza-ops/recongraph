"""Scheduled re-scans of saved investigations. Each monitor re-runs a set of machines on its
targets on an interval, diffs against the previous run, and records what changed. Runs headless
(the same Engine the CLI uses), so it works whether or not the GUI is open."""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .engine import MACHINE_SPECS, Engine, Graph, diff, flag_reasons

DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "recongraph"
MONITORS_DIR = DATA_DIR / "monitors"
MIN_INTERVAL = 300  # seconds — don't let a monitor hammer targets


def _now() -> float:
    return time.time()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")


USER_FIELDS = ("tags", "notes")


def keep_user_annotations(old: Graph, new: Graph) -> None:
    """Tags and notes are the user's, not the scan's: copy them onto the same entities in the fresh scan.
    Without this a finding tagged 'false positive' came back untagged and was alerted as newly flagged."""
    for nid, node in new.nodes.items():
        prev = old.nodes.get(nid)
        if not prev:
            continue
        for field in USER_FIELDS:
            if prev["props"].get(field) and not node["props"].get(field):
                node["props"][field] = prev["props"][field]


def carry_over(old: Graph, new: Graph, nodes: list[dict]) -> None:
    """Copies nodes (and edges between nodes that now exist) from an old graph into a new one."""
    for n in nodes:
        new.nodes[n["id"]] = n
    for eid, e in old.edges.items():
        if eid not in new.edges and e["source"] in new.nodes and e["target"] in new.nodes:
            new.edges[eid] = e


class Monitor:
    """One monitored investigation: targets + machines + interval + run history."""

    def __init__(self, data: dict):
        self.id: str = data["id"]
        self.name: str = data["name"]
        self.targets: list[dict] = data["targets"]          # [{type, value}]
        self.machines: list[str] = data["machines"]
        self.interval: int = max(MIN_INTERVAL, int(data.get("interval", 86400)))
        self.enabled: bool = data.get("enabled", True)
        self.last_run: float | None = data.get("last_run")
        self.next_run: float = data.get("next_run", _now())
        self.history: list[dict] = data.get("history", [])  # [{time, added, gone, newly_flagged, changed}]
        self.running: bool = False

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "targets": self.targets, "machines": self.machines,
                "interval": self.interval, "enabled": self.enabled, "last_run": self.last_run,
                "next_run": self.next_run, "history": self.history[-50:]}

    def summary(self) -> dict:
        last = self.history[-1] if self.history else None
        return {"id": self.id, "name": self.name, "targets": [t["value"] for t in self.targets],
                "machines": self.machines, "interval": self.interval, "enabled": self.enabled,
                "running": self.running,
                "last_run": _iso(self.last_run) if self.last_run else None,
                "next_run": _iso(self.next_run) if self.enabled else None,
                "last_change": last, "runs": len(self.history)}

    @property
    def state_path(self) -> Path:
        return MONITORS_DIR / f"{self.id}.state.json"

    @property
    def def_path(self) -> Path:
        return MONITORS_DIR / f"{self.id}.json"

    def save(self) -> None:
        MONITORS_DIR.mkdir(parents=True, exist_ok=True)
        tmp = self.def_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=1), encoding="utf-8")
        tmp.replace(self.def_path)

    def run_once(self, use_cache: bool = False) -> dict:
        """Scan the targets fresh, diff against the stored state, update history + state. Returns the diff summary."""
        old = Graph.load(self.state_path) if self.state_path.exists() else None
        eng = Engine(use_cache=use_cache)
        for t in self.targets:
            nid = eng.g.add(t["type"], t["value"])
            for m in self.machines:
                spec = MACHINE_SPECS.get(m)
                if spec and spec["type"] == t["type"]:
                    eng.run_spec(spec, nid)
        self.last_run = _now()
        self.next_run = self.last_run + self.interval

        result = {"time": _iso(self.last_run), "added": 0, "gone": 0, "newly_flagged": 0,
                  "changed": False, "details": [], "errors": len(eng.errors)}
        if old is not None:
            keep_user_annotations(old, eng.g)  # before diffing: a dismissed finding must stay dismissed
            d = diff(old, eng.g)
            incomplete = bool(eng.errors)
            if incomplete:
                # Some lookups failed (offline, rate limited, service down). Whatever is "missing" may only be
                # missing because its lookup failed, so don't report it as gone, and keep it in the saved state
                # so the next good run doesn't report it all as new.
                carry_over(old, eng.g, d["gone"])
                result["incomplete"] = True
                d["gone"] = []
            result.update(added=len(d["added"]), gone=len(d["gone"]), newly_flagged=len(d["newly_flagged"]),
                          changed=bool(d["added"] or d["gone"] or d["newly_flagged"]))
            result["details"] = (
                [f"+ {n['type']} {n['value']}" for n in d["added"][:40]] +
                [f"- {n['type']} {n['value']}" for n in d["gone"][:40]] +
                [f"⚑ {n['value']}: {'; '.join(flag_reasons(n['props']))}" for n in d["newly_flagged"]])
            if incomplete:
                result["details"].append(f"! {len(eng.errors)} lookup(s) failed — 'gone' not reported this run: "
                                         + "; ".join(eng.errors[:3]))
            if self.state_path.exists():
                self.state_path.replace(self.state_path.with_suffix(".prev.json"))
        else:
            result["baseline"] = True
        MONITORS_DIR.mkdir(parents=True, exist_ok=True)
        eng.g.save(self.state_path)
        self.history.append(result)
        del self.history[:-50]
        self.save()
        eng.pool.shutdown(wait=False)
        return result


class MonitorManager:
    """Loads monitors, runs a scheduler thread, and calls back on the GUI thread when a run finishes."""

    def __init__(self, on_result=None):
        self.monitors: dict[str, Monitor] = {}
        self.on_result = on_result or (lambda mon_id, result: None)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.load()

    def load(self) -> None:
        if not MONITORS_DIR.is_dir():
            return
        for p in sorted(MONITORS_DIR.glob("*.json")):
            if p.name.endswith((".state.json", ".prev.json", ".tmp")):
                continue
            try:
                self.monitors[p.stem] = Monitor(json.loads(p.read_text()))
            except (OSError, ValueError, KeyError):
                continue

    def list(self) -> list[dict]:
        with self._lock:
            return [m.summary() for m in sorted(self.monitors.values(), key=lambda x: x.name.lower())]

    def create(self, name: str, targets: list[dict], machines: list[str], interval: int) -> Monitor:
        mon = Monitor({"id": uuid.uuid4().hex[:12], "name": name or "Monitor", "targets": targets,
                       "machines": machines, "interval": interval, "next_run": _now()})  # baseline asap
        with self._lock:
            self.monitors[mon.id] = mon
        mon.save()
        return mon

    def update(self, mon_id: str, **fields) -> None:
        with self._lock:
            mon = self.monitors.get(mon_id)
            if not mon:
                return
            for k in ("name", "enabled", "interval", "machines", "targets"):
                if k in fields and fields[k] is not None:
                    setattr(mon, k, max(MIN_INTERVAL, int(fields[k])) if k == "interval" else fields[k])
            if "enabled" in fields and fields["enabled"]:
                mon.next_run = min(mon.next_run, _now())
            mon.save()

    def delete(self, mon_id: str) -> None:
        with self._lock:
            mon = self.monitors.pop(mon_id, None)
        if mon:
            for p in (mon.def_path, mon.state_path, mon.state_path.with_suffix(".prev.json")):
                p.unlink(missing_ok=True)

    def _claim(self, mon: Monitor) -> bool:
        """Marks a monitor as running; False if it already is (scheduler and 'Run now' can race)."""
        with self._lock:
            if mon.running:
                return False
            mon.running = True
            return True

    def run_now(self, mon_id: str) -> None:
        """Trigger a run immediately in the background."""
        with self._lock:
            mon = self.monitors.get(mon_id)
        if mon and self._claim(mon):
            threading.Thread(target=self._run, args=(mon,), daemon=True).start()

    def _run(self, mon: Monitor) -> None:
        """Runs a monitor that has already been claimed."""
        try:
            result = mon.run_once()
        except Exception as ex:  # a monitor run must never kill the scheduler
            result = {"time": _iso(_now()), "changed": False, "error": f"{type(ex).__name__}: {ex}"}
            mon.last_run = _now()
            mon.next_run = mon.last_run + mon.interval
            mon.history.append(result)  # keep a record of failed runs too
            try:
                mon.save()
            except OSError:
                pass
        finally:
            mon.running = False
        if mon.id in self.monitors:  # deleted while it ran -> nothing to report
            self.on_result(mon.id, result)

    def start(self) -> None:
        if self._thread:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(20):
            now = _now()
            with self._lock:
                due = [m for m in self.monitors.values() if m.enabled and m.next_run <= now]
            for mon in due:
                if self._stop.is_set() or not self._claim(mon):
                    continue
                mon.next_run = now + mon.interval  # reserve the slot before the (slow) run
                self._run(mon)
