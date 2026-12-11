"""Run pipeline steps in a QThread so the UI stays responsive."""

from __future__ import annotations

import threading
import urllib.error
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal, Slot

from src.core import pipeline, scan


def describe_error(exc: BaseException) -> str:
    """Turn exceptions from the pipeline into a German message for the user."""
    if isinstance(exc, urllib.error.HTTPError):
        hint = {
            401: "Token ungültig oder abgelaufen",
            403: "Token hat keine Berechtigung",
            404: "Gruppe/Org nicht gefunden oder kein Zugriff",
        }.get(exc.code, "")
        return f"API antwortet {exc.code} für {exc.url}" + (f" ({hint})" if hint else "")
    if isinstance(exc, urllib.error.URLError):
        return f"Server nicht erreichbar: {exc.reason}"
    if isinstance(exc, ValueError | RuntimeError | scan.ScannerNotFound):
        return str(exc)
    return f"Unerwarteter Fehler: {exc!r}"


class PipelineWorker(QObject):
    """Executes ``collect``, ``scan`` or ``run`` (both plus report) for a config."""

    log = Signal(str)
    progress = Signal(int, int)
    phase = Signal(str)
    succeeded = Signal(object)  # findings data (dict) or None after collect only
    failed = Signal(str)
    cancelled = Signal()
    done = Signal()

    def __init__(self, task: str, cfg: dict, limit: int | None = None):
        super().__init__()
        self.task = task
        self.cfg = cfg
        self.limit = limit or None
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def _is_cancelled(self) -> bool:
        return self._cancel.is_set()

    @Slot()
    def run(self) -> None:
        workspace: Path = pipeline.workspace_dir(self.cfg)
        common = {
            "log": self.log.emit,
            "progress": self.progress.emit,
            "cancel": self._is_cancelled,
        }
        try:
            result = None
            if self.task in ("collect", "run"):
                self.phase.emit("Repos holen")
                pipeline.collect(self.cfg, workspace, limit=self.limit, **common)
            if self.task in ("scan", "run"):
                self.phase.emit("Scannen")
                result = pipeline.run_scan(self.cfg, workspace, **common)
                html_path, _ = pipeline.make_report(workspace, result)
                self.log.emit(f"Bericht gespeichert: {html_path}")
            self.succeeded.emit(result)
        except pipeline.Cancelled:
            self.log.emit("Abgebrochen.")
            self.cancelled.emit()
        except Exception as exc:  # noqa: BLE001 - every error must reach the UI
            self.failed.emit(describe_error(exc))
        finally:
            self.done.emit()


def start_worker(worker: PipelineWorker, parent: QObject) -> QThread:
    """Move ``worker`` to a new thread, start it and clean both up afterwards."""
    thread = QThread(parent)
    worker.moveToThread(thread)
    thread.started.connect(worker.run)
    worker.done.connect(thread.quit)
    worker.done.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    thread.start()
    return thread
