"""Render a website to a thumbnail using an offscreen QtWebEngine view.

QtWebEngine must run on the GUI thread, so this can't be an ordinary (worker-thread) transform.
The Bridge drives it on the main thread and hands the resulting data-URL back to the node.
"""
from __future__ import annotations

from PySide6.QtCore import QByteArray, QBuffer, QIODevice, QObject, Qt, QTimer, QUrl, Signal
from PySide6.QtWebEngineWidgets import QWebEngineView

THUMB_WIDTH = 480          # render width (px); page is captured then scaled to this
VIEW_SIZE = (1280, 800)    # offscreen viewport
LOAD_TIMEOUT_MS = 20000
SETTLE_MS = 1200           # wait after load for late paint / JS


class Shot(QObject):
    """One screenshot job. done(url, data_url_or_empty, error)."""
    done = Signal(str, str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.view = QWebEngineView()
        self.view.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
        self.view.resize(*VIEW_SIZE)
        self._url = ""
        self._finished = False
        self.view.loadFinished.connect(self._loaded)

    def capture(self, url: str):
        self._url = url
        self.view.load(QUrl(url))
        QTimer.singleShot(LOAD_TIMEOUT_MS, lambda: self._fail("timed out"))

    def _loaded(self, ok: bool):
        if self._finished:
            return
        if not ok:
            return self._fail("page did not load")
        QTimer.singleShot(SETTLE_MS, self._grab)

    def _grab(self):
        if self._finished:
            return
        try:
            pix = self.view.grab()
            if pix.isNull():
                return self._fail("blank render")
            scaled = pix.scaledToWidth(THUMB_WIDTH, Qt.TransformationMode.SmoothTransformation)
            # crop tall pages so the thumbnail stays a reasonable height
            if scaled.height() > THUMB_WIDTH:
                scaled = scaled.copy(0, 0, scaled.width(), THUMB_WIDTH)
            ba = QByteArray()
            buf = QBuffer(ba)
            buf.open(QIODevice.OpenModeFlag.WriteOnly)
            scaled.save(buf, "JPEG", 72)
            data_url = "data:image/jpeg;base64," + bytes(ba.toBase64()).decode("ascii")
            self._emit(data_url, "")
        except Exception as ex:
            self._fail(f"{type(ex).__name__}: {ex}")

    def _fail(self, why: str):
        self._emit("", why)

    def _emit(self, data_url: str, error: str):
        if self._finished:
            return
        self._finished = True
        self.done.emit(self._url, data_url, error)
        self.view.stop()
        self.view.deleteLater()
