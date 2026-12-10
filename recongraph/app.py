"""Desktop shell: a Qt window hosting the Cytoscape graph, bridged to Python transforms."""
from __future__ import annotations

import base64
import re
import os
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PySide6.QtCore import QObject, QUrl, Signal, Slot
import shutil
import subprocess
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import QWebEngineSettings
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QFileDialog, QMainWindow

from . import cache, config, monitor, plugins, report
from .csvexport import graph_to_csv
from . import transforms  # noqa: F401  (registers transforms)
from .model import (ENTITY_TYPES, FREE_TEXT_TYPES, Entity, guess_type, invalid_reason, run_transform,
                    transforms_for)

WEB_DIR = Path(__file__).resolve().parent / "web"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "recongraph"
AUTOSAVE = DATA_DIR / "autosave.json"


class Bridge(QObject):
    transformDone = Signal(str)
    transformFailed = Signal(str)
    graphLoaded = Signal(str)
    listImported = Signal(str)
    compareLoaded = Signal(str)
    monitorsChanged = Signal(str)   # monitor list changed / a run finished
    screenshotDone = Signal(str, str, str)   # url, dataUrl, error
    _finished = Signal(str, bool)  # internal: worker thread -> GUI thread
    _monitorResult = Signal(str, str)  # internal: scheduler thread -> GUI thread

    def __init__(self, window: QMainWindow):
        super().__init__()
        self.window = window
        self.pool = ThreadPoolExecutor(max_workers=8)
        self._finished.connect(self._relay)
        self._monitorResult.connect(self._onMonitorResult)
        self.monitors = monitor.MonitorManager(
            on_result=lambda mid, res: self._monitorResult.emit(mid, json.dumps(res, default=str)))
        self.monitors.start()
        self._shots = []       # in flight (refs kept so Qt doesn't collect them)
        self._shot_queue = []  # waiting for a free slot

    @Slot(str, bool)
    def _relay(self, payload: str, ok: bool):
        (self.transformDone if ok else self.transformFailed).emit(payload)

    @Slot(result=str)
    def externalInventory(self) -> str:
        from .external_tools import installed_tools
        return json.dumps(installed_tools())

    @Slot(result=str)
    def externalHistory(self) -> str:
        import sqlite3
        from . import import_history
        try:
            return json.dumps({"rows": import_history.recent(20)})
        except (OSError, sqlite3.Error):
            return json.dumps({"error": "Local import history unavailable"})

    @Slot(str, result=str)
    def recordExternalImport(self, payload: str) -> str:
        import sqlite3
        from . import import_history
        try:
            summary = json.loads(payload)
            if summary.get("source") not in ("ffuf", "gobuster"):
                raise ValueError("Unsupported source")
            import_history.record(summary)
            return json.dumps({"ok": True})
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError):
            return json.dumps({"error": "Unable to record import history"})

    @Slot(str, str, result=str)
    def externalImport(self, target: str, source: str) -> str:
        from .external_tools import import_report
        if source not in ("ffuf", "gobuster"):
            return json.dumps({"error": "Unsupported report format"})
        file_filter = "JSON (*.json)" if source == "ffuf" else "Text (*.txt);;All files (*)"
        path, _ = QFileDialog.getOpenFileName(self.window, "Import report", "", file_filter)
        if not path:
            return json.dumps({"cancelled": True})
        try:
            result = import_report(source, path, target)
            return json.dumps({"root": Entity("URL", target, result.props).to_dict(),
                               "children": [{"entity": e.to_dict(), "label": label}
                                            for e, label in result.children],
                               "summary": result.props["external_import"]})
        except (OSError, ValueError, TypeError) as ex:
            return json.dumps({"error": str(ex)})

    @Slot(result=str)
    def entityTypes(self) -> str:
        return json.dumps(ENTITY_TYPES)

    @Slot(str, result=str)
    def listTransforms(self, entity_type: str) -> str:
        return json.dumps([{"name": t.name, "description": t.description,
                            "needsKey": t.needs_key, "active": t.active,
                            "hasKey": config.has_key(t.needs_key) if t.needs_key else True}
                           for t in transforms_for(entity_type)])

    @Slot(str, str, result=str)
    def prepareEntities(self, text: str, type_override: str) -> str:
        """Splits pasted text into entities: type detection + canonical values (same rules as the CLI).
        Invalid values are skipped and reported back with a reason."""
        out, seen, skipped = [], set(), []
        forced = type_override if type_override in ENTITY_TYPES else None
        # names ("Acme Ltd", "London, UK") are one per line; everything else may be a space/comma list
        parts = text.splitlines() if forced in FREE_TEXT_TYPES else re.split(r"[\s,;]+", text)
        for raw in parts:
            raw = raw.strip() if forced in FREE_TEXT_TYPES else raw.strip().strip("\"'<>()[]").rstrip(".,;")
            if not raw:
                continue
            etype = forced or guess_type(raw)
            ent = Entity(etype, raw)
            why = invalid_reason(ent.type, ent.value)
            if why:
                skipped.append(f"{raw} ({why})")
                continue
            if ent.id not in seen:
                seen.add(ent.id)
                out.append({"id": ent.id, "type": ent.type, "value": ent.value})
        return json.dumps({"entities": out, "skipped": skipped})

    @Slot(result=str)
    def machineSpecs(self) -> str:
        from .engine import GUI_MACHINES, MACHINE_SPECS
        return json.dumps({"specs": MACHINE_SPECS, "gui": GUI_MACHINES})

    @Slot(result=str)
    def clearCache(self) -> str:
        return str(cache.clear())

    @Slot(result=str)
    def pluginStatus(self) -> str:
        return json.dumps({"dir": str(plugins.PLUGIN_DIR), "loaded": PLUGIN_RESULTS})

    @Slot()
    def openForCompare(self):
        path, _ = QFileDialog.getOpenFileName(self.window, "Compare with saved investigation", "",
                                              "ReconGraph (*.json)")
        if path:
            self.compareLoaded.emit(json.dumps({"name": Path(path).name,
                                                "graph": json.loads(Path(path).read_text(encoding="utf-8"))}))

    @Slot(result=str)
    def getSettings(self) -> str:
        vals = config.load()
        return json.dumps({"values": {k: v for k, v in vals.items() if k in config.KEYS},
                           "scope": "\n".join(config.scope()), "labels": config.KEYS,
                           "group_threshold": vals.get("group_threshold"),
                           "path": str(config.CONFIG_PATH)})

    @Slot(result=str)
    def scopeInfo(self) -> str:
        return json.dumps(config.scope())

    @Slot(str)
    def saveSettings(self, data: str):
        config.save(json.loads(data))

    @Slot(str, str)
    def exportReport(self, graph_json: str, png_data_url: str):
        path, _ = QFileDialog.getSaveFileName(self.window, "Export report", "recongraph-report.html",
                                              "HTML (*.html)")
        if path:
            Path(path).write_text(report.build(json.loads(graph_json), png_data_url), encoding="utf-8")

    @Slot(str, str, str, bool)
    def runTransform(self, job_id: str, node_json: str, name: str, force: bool):
        node = json.loads(node_json)
        ent = Entity(node["type"], node["value"], node.get("props") or {})
        self.pool.submit(self._work, job_id, node["id"], ent, name, force)

    def _work(self, job_id: str, source_id: str, ent: Entity, name: str, force: bool = False):
        base = {"jobId": job_id, "sourceId": source_id, "transform": name}
        try:
            hit = None if force else cache.get(ent.type, ent.value, name)
            if hit:
                data, ts = hit
                base.update(data, cachedAt=ts)
            else:
                res = run_transform(name, ent)
                data = {"props": res.props, "links": res.links, "children": [
                    {"entity": c.to_dict(), "label": label} for c, label in res.children]}
                cache.put(ent.type, ent.value, name, data)
                base.update(data)
            self._finished.emit(json.dumps(base, default=str), True)
        except Exception as ex:
            print(f"[{name}] {ent.value}: {type(ex).__name__}: {ex}", file=sys.stderr)
            base["error"] = f"{type(ex).__name__}: {ex}"
            self._finished.emit(json.dumps(base), False)

    # ---- website screenshots (must run on the GUI thread) ----
    @Slot(str)
    def screenshot(self, url: str):
        self._shot_queue.append(url)
        self._pump_shots()

    def _pump_shots(self):
        from .screenshot import MAX_PARALLEL, Shot
        while self._shot_queue and len(self._shots) < MAX_PARALLEL:
            url = self._shot_queue.pop(0)
            shot = Shot(self)
            self._shots.append(shot)

            def finished(u, data_url, error, shot=shot):
                self.screenshotDone.emit(u, data_url, error)
                if shot in self._shots:
                    self._shots.remove(shot)
                self._pump_shots()
            shot.done.connect(finished)
            shot.capture(url)

    # ---- monitoring ----
    @Slot(result=str)
    def listMonitors(self) -> str:
        return json.dumps(self.monitors.list())

    @Slot(str, result=str)
    def createMonitor(self, payload: str) -> str:
        d = json.loads(payload)
        mon = self.monitors.create(d.get("name", ""), d["targets"], d["machines"], int(d["interval"]))
        self.monitorsChanged.emit(self.listMonitors())
        return mon.id

    @Slot(str)
    def updateMonitor(self, payload: str):
        d = json.loads(payload)
        self.monitors.update(d.pop("id"), **d)
        self.monitorsChanged.emit(self.listMonitors())

    @Slot(str)
    def deleteMonitor(self, mon_id: str):
        self.monitors.delete(mon_id)
        self.monitorsChanged.emit(self.listMonitors())

    @Slot(str)
    def runMonitorNow(self, mon_id: str):
        self.monitors.run_now(mon_id)
        self.monitorsChanged.emit(self.listMonitors())

    @Slot(str, result=str)
    def monitorState(self, mon_id: str) -> str:
        mon = self.monitors.monitors.get(mon_id)
        if mon and mon.state_path.exists():
            return mon.state_path.read_text(encoding="utf-8")
        return ""

    def _onMonitorResult(self, mon_id: str, result_json: str):
        result = json.loads(result_json)
        self.monitorsChanged.emit(self.listMonitors())
        mon = self.monitors.monitors.get(mon_id)
        name = mon.name if mon else "Monitor"
        if result.get("error"):
            self.window.notify("ReconGraph monitor error", f"{name}: {result['error']}")
        elif result.get("changed"):
            bits = []
            if result.get("added"):
                bits.append(f"{result['added']} new")
            if result.get("newly_flagged"):
                bits.append(f"{result['newly_flagged']} newly flagged")
            if result.get("gone"):
                bits.append(f"{result['gone']} gone")
            self.window.notify(f"ReconGraph: {name} changed", ", ".join(bits) or "changes detected")

    @Slot(str)
    def saveGraph(self, graph_json: str):
        path, _ = QFileDialog.getSaveFileName(self.window, "Save investigation",
                                              "investigation.rgraph.json", "ReconGraph (*.json)")
        if path:
            Path(path).write_text(graph_json, encoding="utf-8")

    @Slot()
    def openGraph(self):
        path, _ = QFileDialog.getOpenFileName(self.window, "Open investigation", "",
                                              "ReconGraph (*.json)")
        if path:
            self.graphLoaded.emit(Path(path).read_text(encoding="utf-8"))

    @Slot(str)
    def autosave(self, graph_json: str):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = AUTOSAVE.with_suffix(".tmp")
        tmp.write_text(graph_json, encoding="utf-8")
        tmp.replace(AUTOSAVE)  # atomic, so a crash mid-write can't corrupt it

    @Slot(result=str)
    def autosaveInfo(self) -> str:
        try:
            g = json.loads(AUTOSAVE.read_text(encoding="utf-8"))
            n = len(g.get("elements", {}).get("nodes", []))
            from datetime import datetime
            when = datetime.fromtimestamp(AUTOSAVE.stat().st_mtime).strftime("%d %b %H:%M")
            return json.dumps({"exists": n > 0, "count": n, "when": when})
        except (OSError, ValueError):
            return json.dumps({"exists": False})

    @Slot()
    def restoreAutosave(self):
        self.graphLoaded.emit(AUTOSAVE.read_text(encoding="utf-8"))

    @Slot()
    def importList(self):
        path, _ = QFileDialog.getOpenFileName(self.window, "Import entities (one per line)", "",
                                              "Text / CSV (*.txt *.csv *.lst);;All files (*)")
        if path:
            self.listImported.emit(Path(path).read_text(encoding="utf-8", errors="replace"))

    @Slot(str)
    def exportCsv(self, graph_json: str):
        path, _ = QFileDialog.getSaveFileName(self.window, "Export CSV", "entities.csv", "CSV (*.csv)")
        if path:
            Path(path).write_text(graph_to_csv(json.loads(graph_json)), encoding="utf-8", newline="")

    @Slot(str)
    def exportPng(self, data_url: str):
        path, _ = QFileDialog.getSaveFileName(self.window, "Export image", "graph.png", "PNG (*.png)")
        if path:
            Path(path).write_bytes(base64.b64decode(data_url.split(",", 1)[1]))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("ReconGraph")
        self.resize(1400, 900)
        self.view = QWebEngineView(self)
        s = self.view.settings()
        s.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, True)
        self.bridge = Bridge(self)
        self.channel = QWebChannel(self.view.page())
        self.channel.registerObject("bridge", self.bridge)
        self.view.page().setWebChannel(self.channel)
        self.view.load(QUrl.fromLocalFile(str(WEB_DIR / "index.html")))
        self.setCentralWidget(self.view)
        self._closing = False
        self.tray = None
        icon = QIcon(str(Path(__file__).resolve().parent / "icon.svg"))
        try:
            from PySide6.QtWidgets import QSystemTrayIcon
            if QSystemTrayIcon.isSystemTrayAvailable():
                self.tray = QSystemTrayIcon(icon, self)
                self.tray.setToolTip("ReconGraph")
                self.tray.show()
        except Exception:
            self.tray = None

    def notify(self, title: str, message: str):
        """Desktop notification: system tray balloon, with notify-send as a fallback on Linux."""
        if self.tray is not None:
            from PySide6.QtWidgets import QSystemTrayIcon
            self.tray.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, 15000)
            return
        if shutil.which("notify-send"):
            try:
                subprocess.Popen(["notify-send", "-a", "ReconGraph", title, message])
            except OSError:
                pass

    def closeEvent(self, event):
        """Grab the graph from the page and autosave it before closing."""
        if self._closing:
            return event.accept()
        event.ignore()
        self._closing = True

        self.bridge.monitors.stop()

        def save_and_close(graph_json):
            try:
                if graph_json:
                    self.bridge.autosave(graph_json)
            finally:
                self.close()
        self.view.page().runJavaScript("typeof graphJson === 'function' ? graphJson() : ''", 0, save_and_close)


PLUGIN_RESULTS: list = []


def main():
    plugins.ensure_example()
    PLUGIN_RESULTS.extend(plugins.load_plugins())
    app = QApplication(sys.argv)
    app.setApplicationName("ReconGraph")
    app.setDesktopFileName("recongraph")
    app.setWindowIcon(QIcon(str(Path(__file__).resolve().parent / "icon.svg")))
    w = MainWindow()
    w.show()
    rc = app.exec()
    # Autosave already ran in closeEvent. Don't let a hung network request in a worker thread
    # keep the process alive after the window is gone.
    w.bridge.pool.shutdown(wait=False, cancel_futures=True)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)


if __name__ == "__main__":
    main()
