"""Desktop shell: a Qt window hosting the Cytoscape graph, bridged to Python transforms."""
from __future__ import annotations

import base64
import re
import os
import json
import sys
from concurrent.futures import CancelledError, ThreadPoolExecutor
from pathlib import Path
from threading import Event

from PySide6.QtCore import QEvent, QFile, QObject, Qt, QUrl, Signal, Slot
import shutil
import subprocess
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import QWebEngineSettings
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QFileDialog, QMainWindow, QMessageBox, QWidget

from . import cache, config, monitor, plugins, report
from .csvexport import graph_to_csv
from . import transforms  # noqa: F401  (registers transforms)
from .model import (ENTITY_TYPES, FREE_TEXT_TYPES, Entity, guess_type, invalid_reason, run_transform,
                    transforms_for)

def _res_base() -> Path:
    """Where bundled files live: the PyInstaller extraction dir when frozen, else this package."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))


WEB_DIR = _res_base() / "web"
ICON = _res_base() / "icon.svg"
DATA_DIR = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "recongraph"
AUTOSAVE = DATA_DIR / "autosave.json"


class Bridge(QObject):
    transformDone = Signal(str)
    transformFailed = Signal(str)
    graphLoaded = Signal(str)
    listImported = Signal(str)
    projectDeleted = Signal(str)  # {"name", "trashed"} after the open project's file is deleted
    fileState = Signal(str)   # {"name", "saved", "error", "recent"} after open/save/new
    reportDropped = Signal(str)  # {"source", "name"}: a report was dropped, ask for its target
    compareLoaded = Signal(str)
    monitorsChanged = Signal(str)   # monitor list changed / a run finished
    screenshotDone = Signal(str, str, str)   # url, dataUrl, error
    externalProgress = Signal(str, int, int)
    externalDone = Signal(str)
    _externalFinished = Signal(str)
    _finished = Signal(str, bool)  # internal: worker thread -> GUI thread
    _monitorResult = Signal(str, str)  # internal: scheduler thread -> GUI thread

    def __init__(self, window: QMainWindow):
        super().__init__()
        self.window = window
        self.pool = ThreadPoolExecutor(max_workers=8)
        self._external_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="report-import")
        self._external_cancel: Event | None = None
        self._assessment_summary: dict | None = None
        self._externalFinished.connect(self._finishExternalImport)
        self._finished.connect(self._relay)
        self.current_path: Path | None = None
        self._dropped_report: tuple[str, str] | None = None  # (source, path) waiting for a target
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
        from .external_tools import tool_inventory
        return json.dumps(tool_inventory())

    @Slot(result=str)
    def externalHistory(self) -> str:
        import sqlite3
        from . import import_history
        try:
            return json.dumps({"rows": import_history.recent(20)})
        except (OSError, sqlite3.Error):
            return json.dumps({"error": "Local import history unavailable"})

    @Slot(str, result=str)
    def securityDashboard(self, payload: str) -> str:
        import sqlite3
        from . import assessment, import_history

        self._assessment_summary = None
        try:
            summary = assessment.summarize(json.loads(payload))
        except (ValueError, TypeError, KeyError, AttributeError):
            return json.dumps({"error": "Unable to read the current graph"})
        self._assessment_summary = summary
        data = {"assessment": summary, "brief": assessment.analysis_brief(summary),
                "category_titles": {category.id: category.title for category in assessment.CATEGORIES}}
        try:
            data["history"] = import_history.overview()
        except (OSError, sqlite3.Error):
            data["history_error"] = "Local assessment history unavailable"
        return json.dumps(data)

    @Slot(result=str)
    def saveAssessmentSnapshot(self) -> str:
        import sqlite3
        from . import import_history

        if self._assessment_summary is None:
            return json.dumps({"error": "Open the dashboard to prepare an assessment snapshot"})
        try:
            import_history.record_assessment(self._assessment_summary)
        except (OSError, sqlite3.Error):
            return json.dumps({"error": "Unable to save assessment snapshot"})
        self._assessment_summary = None
        try:
            return json.dumps({"history": import_history.overview()})
        except (OSError, sqlite3.Error):
            return json.dumps({"history_error": "Local assessment history unavailable"})

    @Slot(str, result=str)
    def recordExternalImport(self, payload: str) -> str:
        import sqlite3
        from . import import_history
        try:
            import_history.record(json.loads(payload))
            return json.dumps({"ok": True})
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError):
            return json.dumps({"error": "Unable to record import history"})

    @Slot(str, str)
    def externalImport(self, target: str, source: str):
        from .external_tools import CATALOG

        if self._external_cancel is not None:
            return
        tool = CATALOG.get(source)
        if tool is None or tool.report is None:
            self.externalDone.emit(json.dumps({"error": "Unsupported report format"}))
            return
        cancelled = Event()
        self._external_cancel = cancelled
        dropped, self._dropped_report = self._dropped_report, None
        if dropped and dropped[0] == source:  # a report dropped onto the window: no file dialog needed
            path = dropped[1]
        else:
            path, _ = QFileDialog.getOpenFileName(self.window, "Import report", "", tool.report.file_filter)
        if not path or cancelled.is_set():
            self._finishExternalImport(json.dumps({"cancelled": True}))
            return
        self._external_pool.submit(self._readExternalImport, target, source, path, cancelled)

    def _readExternalImport(self, target: str, source: str, path: str, cancelled: Event):
        from .external_tools import import_report

        try:
            result = import_report(source, path, target, progress=self.externalProgress.emit,
                                   cancelled=cancelled.is_set)
            response = {"root": Entity("URL", target, result.props).to_dict(),
                        "children": [{"entity": e.to_dict(), "label": label}
                                     for e, label in result.children],
                        "summary": result.props["external_import"]}
        except CancelledError:
            response = {"cancelled": True}
        except OSError:
            response = {"error": "Unable to read report file"}
        except (ValueError, TypeError) as ex:
            response = {"error": str(ex)}
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Report import failed")
            response = {"error": "Unable to import report"}
        self._externalFinished.emit(json.dumps(response))

    @Slot(str)
    def _finishExternalImport(self, payload: str):
        if self._external_cancel is not None and self._external_cancel.is_set():
            payload = json.dumps({"cancelled": True})
        self._external_cancel = None
        self.externalDone.emit(payload)

    @Slot()
    def cancelExternalImport(self):
        if self._external_cancel is not None:
            self._external_cancel.set()

    def closeExternalImports(self):
        self.cancelExternalImport()
        self._external_pool.shutdown(wait=False, cancel_futures=True)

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

    @Slot(str, result=str)
    def explain(self, payload: str) -> str:
        """Plain-English explanation of a node (with its neighbourhood) or of a link."""
        from .explain import explain_entity, explain_link
        try:
            req = json.loads(payload)
            if req.get("path"):
                from .explain import explain_path
                return json.dumps(explain_path(req["path"]["nodes"], req["path"]["edges"]))
            if req.get("link"):
                return json.dumps(explain_link(req["link"].get("label", ""), req["source"], req["target"]))
            return json.dumps(explain_entity(req["node"], req.get("nodes"), req.get("edges")))
        except (ValueError, TypeError, KeyError, AttributeError):
            return json.dumps({"error": "no explanation available"})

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
        """Ctrl+S: save to the open file, or ask for a name if there isn't one yet."""
        self._save(graph_json, ask=self.current_path is None)

    @Slot(str)
    def saveGraphAs(self, graph_json: str):
        self._save(graph_json, ask=True)

    def _save(self, graph_json: str, ask: bool):
        path = self.current_path
        if ask:
            start = str(path) if path else "investigation.rgraph.json"
            chosen, _ = QFileDialog.getSaveFileName(self.window, "Save investigation", start, "ReconGraph (*.json)")
            if not chosen:
                return
            path = Path(chosen)
        try:
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(graph_json, encoding="utf-8")
            tmp.replace(path)  # atomic: a failed save never leaves a half-written investigation
        except OSError as ex:
            self._file_state(error=f"Couldn't save {path.name}: {ex.strerror or ex}")
            return
        self.current_path = path
        self._file_state(saved=True)

    @Slot()
    def openGraph(self):
        path, _ = QFileDialog.getOpenFileName(self.window, "Open investigation", "",
                                              "ReconGraph (*.json)")
        if path:
            self.openPath(path)

    @Slot(str)
    def openPath(self, path: str):
        """Open a saved investigation (from the dialog, recent files or drag and drop)."""
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as ex:
            self._file_state(error=f"Couldn't open {p.name}: {getattr(ex, 'strerror', None) or ex}")
            return
        if not looks_like_investigation(text):
            # never make a foreign file "current": Ctrl+S would overwrite it with the graph
            self._file_state(error=f"Couldn't open {p.name}: it isn't a ReconGraph investigation")
            return
        self.current_path = p
        self.graphLoaded.emit(text)
        self._file_state(saved=True)

    def handleDroppedPaths(self, paths: list[str]):
        """Files dropped onto the window: open investigations, stage reports for import, add lists."""
        for path in paths:
            kind, text = classify_drop(path)
            name = Path(path).name
            if kind == "investigation":
                self.openPath(path)
            elif kind in ("ffuf", "gobuster"):
                self._dropped_report = (kind, path)
                self.reportDropped.emit(json.dumps({"source": kind, "name": name}))
            elif kind == "list":
                self.listImported.emit(text)
            else:
                self._file_state(error=f"Couldn't use {name}: {kind}")

    @Slot()
    def clearDroppedReport(self):
        self._dropped_report = None

    @Slot()
    def newFile(self):
        self.current_path = None
        self._file_state(saved=True)

    @Slot(str, result=str)
    def timeline(self, graph_json: str) -> str:
        from .timeline import KINDS, events
        try:
            return json.dumps({"events": events(json.loads(graph_json)), "kinds": KINDS})
        except (ValueError, TypeError, AttributeError) as ex:
            return json.dumps({"events": [], "kinds": KINDS, "error": str(ex)})

    @Slot(result=str)
    def projectSummaries(self) -> str:
        from .projects import summary
        return json.dumps([summary(p) for p in recent_files()])

    @Slot(str, result=str)
    def forgetRecent(self, path: str) -> str:
        """Remove a project from the recent list (the file itself is untouched). Returns the new list."""
        forget_recent(Path(path))
        return json.dumps([{"path": str(p), "name": p.name} for p in recent_files()])

    @Slot()
    def deleteProject(self):
        """Delete the open project's file (after asking). It goes to the bin where the OS has one."""
        path = self.current_path
        if path is None:
            self._file_state(error="This project hasn't been saved to a file yet, so there's nothing to delete. "
                                   "Use New to clear the graph.")
            return
        if not self._confirm("Delete project",
                             f"Delete the project \u201c{path.name}\u201d?\n\n{path}\n\n"
                             "The file is moved to the bin (Trash) and the graph is closed."):
            return
        trashed, gone = False, not path.exists()  # deleted outside the app: just close it
        if not gone:
            try:
                trashed = QFile.moveToTrash(str(path))
                if isinstance(trashed, tuple):  # some PySide6 versions return (ok, path_in_trash)
                    trashed = trashed[0]
                if not trashed:
                    path.unlink(missing_ok=True)
            except OSError as ex:
                self._file_state(error=f"Couldn't delete {path.name}: {ex.strerror or ex}")
                return
        forget_recent(path)
        self.current_path = None
        self.projectDeleted.emit(json.dumps({"name": path.name, "trashed": bool(trashed), "gone": gone}))
        self._file_state(saved=True)

    def _confirm(self, title: str, text: str) -> bool:
        box = QMessageBox(QMessageBox.Question, title, text, QMessageBox.Yes | QMessageBox.No, self.window)
        box.setTextFormat(Qt.PlainText)  # file names are data: "<b>x.json" must not render as HTML
        box.setDefaultButton(QMessageBox.No)
        return box.exec() == QMessageBox.Yes

    @Slot(str)
    def setTitle(self, title: str):
        self.window.setWindowTitle(title[:200])

    def _file_state(self, saved: bool = False, error: str = ""):
        if self.current_path is not None and saved:
            remember_recent(self.current_path)
        self.fileState.emit(json.dumps({
            "name": self.current_path.name if self.current_path else "", "saved": saved, "error": error,
            "recent": [{"path": str(p), "name": p.name} for p in recent_files()]}))

    @Slot()
    def requestFileState(self):
        self._file_state(saved=True)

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
        self.current_path = None  # restored work isn't in any file yet
        self.graphLoaded.emit(AUTOSAVE.read_text(encoding="utf-8"))
        self._file_state(saved=False)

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


RECENT = DATA_DIR / "recent.json"
MAX_RECENT = 8


MAX_DROP_BYTES = 10 * 1024 * 1024


def classify_drop(path: str) -> tuple[str, str]:
    """('investigation' | 'ffuf' | 'gobuster' | 'list' | <reason it can't be used>, text)."""
    p = Path(path)
    try:
        if not p.is_file():
            return "it isn't a file", ""
        if p.stat().st_size > MAX_DROP_BYTES:
            return "it's larger than 10 MB", ""
        raw = p.read_bytes()
    except OSError as ex:
        return f"can't read it ({ex.strerror or ex})", ""
    if b"\x00" in raw[:8192]:
        return "it looks like a binary file, not text", ""
    text = raw.decode("utf-8", "replace")
    if looks_like_investigation(text):
        return "investigation", text
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        return "ffuf", text
    from .external_tools import _GOBUSTER_LINE
    if any(_GOBUSTER_LINE.fullmatch(line.strip()) for line in text.splitlines()[:5000] if "(Status:" in line):
        return "gobuster", text
    if data is not None:
        return "it's JSON but not an investigation or an ffuf report", ""
    return "list", text


def looks_like_investigation(text: str) -> bool:
    try:
        g = json.loads(text)
    except ValueError:
        return False
    els = g.get("elements") if isinstance(g, dict) else None
    return isinstance(els, dict) and isinstance(els.get("nodes", []), list) and isinstance(els.get("edges", []), list)


def recent_files() -> list[Path]:
    try:
        items = json.loads(RECENT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [Path(p) for p in items if isinstance(p, str) and Path(p).is_file()][:MAX_RECENT]


def remember_recent(path: Path) -> None:
    items = [str(path.resolve())] + [str(p) for p in recent_files() if p.resolve() != path.resolve()]
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        RECENT.write_text(json.dumps(items[:MAX_RECENT]), encoding="utf-8")
    except OSError:
        pass


def forget_recent(path: Path) -> None:
    items = [str(p) for p in recent_files() if p.resolve() != path.resolve()]
    try:
        RECENT.write_text(json.dumps(items), encoding="utf-8")
    except OSError:
        pass


class DropFilter(QObject):
    def __init__(self, bridge, parent=None):
        super().__init__(parent)
        self.bridge = bridge

    def attach(self, view):
        for w in [view.focusProxy(), *view.findChildren(QWidget)]:
            if w is not None:
                w.installEventFilter(self)

    @staticmethod
    def _paths(event):
        md = event.mimeData()
        return [u.toLocalFile() for u in md.urls() if u.isLocalFile()] if md and md.hasUrls() else []

    def eventFilter(self, obj, event):
        et = event.type()
        if et in (QEvent.Type.DragEnter, QEvent.Type.DragMove) and self._paths(event):
            event.acceptProposedAction()
            return True
        if et == QEvent.Type.Drop and self._paths(event):
            event.acceptProposedAction()
            self.bridge.handleDroppedPaths(self._paths(event))
            return True
        return False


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
        # Catch file drops in Qt (where the real path is known). Without this Chromium would navigate
        # the app's page to the dropped file. Chromium's input widget only exists once the page loads.
        self._drops = DropFilter(self.bridge, self)
        self.view.installEventFilter(self._drops)
        self.view.loadFinished.connect(lambda _ok: self._drops.attach(self.view))
        self._closing = False
        self.tray = None
        icon = QIcon(str(ICON))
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
        self.bridge.closeExternalImports()

        def save_and_close(graph_json):
            try:
                if graph_json:
                    self.bridge.autosave(graph_json)
            finally:
                self.close()
        self.view.page().runJavaScript("typeof graphJson === 'function' ? graphJson() : ''", 0, save_and_close)


PLUGIN_RESULTS: list = []


def main():
    if "--version" in sys.argv[1:]:
        from . import __version__
        print(f"ReconGraph {__version__} by b1tza")
        return
    selftest = "--selftest" in sys.argv[1:]
    plugins.ensure_example()
    PLUGIN_RESULTS.extend(plugins.load_plugins())
    app = QApplication([a for a in sys.argv if a != "--selftest"])
    app.setApplicationName("ReconGraph")
    app.setDesktopFileName("recongraph")
    app.setWindowIcon(QIcon(str(ICON)))
    w = MainWindow()
    w.show()
    if selftest:  # boot, confirm the embedded browser loads the UI, then exit — used by CI and packaging
        from PySide6.QtCore import QTimer
        rc = {"code": 2}

        def report(ok, ready):
            print("selftest: UI loaded and ready" if ok and ready else "selftest: FAILED", flush=True)
            rc.update(code=0 if ok and ready else 1)
            app.quit()

        def done(ok):
            w.view.page().runJavaScript(
                "typeof cy !== 'undefined' && typeof FILE_ACTIONS === 'object'", 0,
                lambda ready: report(ok, ready))
        w.view.loadFinished.connect(done)
        QTimer.singleShot(30000, lambda: (print("selftest: timed out", flush=True), app.quit()))
        app.exec()
        w.bridge.pool.shutdown(wait=False, cancel_futures=True)
        os._exit(rc["code"])
    rc = app.exec()
    # Autosave already ran in closeEvent. Don't let a hung network request in a worker thread
    # keep the process alive after the window is gone.
    w.bridge.pool.shutdown(wait=False, cancel_futures=True)
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)


if __name__ == "__main__":
    main()
