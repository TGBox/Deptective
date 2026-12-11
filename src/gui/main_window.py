"""Main window: toolbar, results, log and progress for background runs."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QByteArray, QSettings, Qt, QUrl
from PySide6.QtGui import QAction, QDesktopServices, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QToolBar,
    QWidget,
)

from src.core import config, pipeline
from src.core.report import write_csv
from src.gui.results_view import ResultsView
from src.gui.settings_dialog import SettingsDialog
from src.gui.theme import stylesheet
from src.gui.workers import PipelineWorker, start_worker

DEFAULT_CONFIG = "deptective.toml"


class MainWindow(QMainWindow):
    def __init__(self, settings: QSettings | None = None):
        super().__init__()
        self.setWindowTitle("Deptective")
        self.settings = settings or QSettings("Deptective", "Deptective")
        self.config_path = Path(
            str(self.settings.value("config_path", str(Path.cwd() / DEFAULT_CONFIG)))
        )
        self.cfg: dict | None = None
        self.worker: PipelineWorker | None = None
        self.thread = None

        self.results = ResultsView()
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(5000)
        self.log.setPlaceholderText("Protokoll")

        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.results)
        split.addWidget(self.log)
        split.setStretchFactor(0, 4)
        split.setStretchFactor(1, 1)
        self.setCentralWidget(split)

        self._build_actions()
        self._build_toolbar()
        self._build_menu()
        self._build_statusbar()

        self._restore_window()
        self.apply_theme(str(self.settings.value("theme", "light")))
        self.load_config(show_errors=False)

    # ------------------------------------------------------------ setup

    def _action(self, text: str, slot, shortcut: str | None = None, tip: str = "") -> QAction:
        act = QAction(text, self)
        act.triggered.connect(slot)
        if shortcut:
            act.setShortcut(QKeySequence(shortcut))
        if tip:
            act.setStatusTip(tip)
            act.setToolTip(tip)
        return act

    def _build_actions(self) -> None:
        self.act_run = self._action(
            "Alles ausführen",
            lambda: self.start("run"),
            "Ctrl+R",
            "Repos holen, scannen und Bericht erstellen",
        )
        self.act_collect = self._action(
            "Repos holen", lambda: self.start("collect"), tip="Repos auflisten und klonen"
        )
        self.act_scan = self._action(
            "Scannen", lambda: self.start("scan"), tip="Geklonte Repos mit OSV-Scanner prüfen"
        )
        self.act_report = self._action(
            "Bericht öffnen", self.open_report, "Ctrl+B", "HTML-Bericht erzeugen und öffnen"
        )
        self.act_csv = self._action("CSV exportieren …", self.export_csv, tip="Alle Funde als CSV")
        self.act_settings = self._action("Einstellungen …", self.open_settings, "Ctrl+,")
        self.act_open_config = self._action("Konfiguration öffnen …", self.choose_config)
        self.act_fullscreen = self._action("Vollbild", self.toggle_fullscreen, "F11")
        self.act_fullscreen.setCheckable(True)
        self.act_dark = self._action("Dunkles Design", self._toggle_theme)
        self.act_dark.setCheckable(True)
        self.act_quit = self._action("Beenden", self.close, "Ctrl+Q")
        self.run_actions = [self.act_run, self.act_collect, self.act_scan]

    def _build_toolbar(self) -> None:
        tb = QToolBar("Aktionen")
        tb.setObjectName("main_toolbar")
        tb.setMovable(False)
        for act in (self.act_run, self.act_collect, self.act_scan):
            tb.addAction(act)
        tb.addSeparator()
        tb.addAction(self.act_report)
        tb.addAction(self.act_csv)
        tb.addSeparator()
        tb.addWidget(QLabel(" Max. Repos "))
        self.limit = QSpinBox()
        self.limit.setRange(0, 10000)
        self.limit.setSpecialValueText("alle")
        self.limit.setToolTip("Für Testläufe: nur die ersten N Repos holen (0 = alle)")
        tb.addWidget(self.limit)
        spacer = QWidget()
        spacer.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        tb.addWidget(spacer)
        tb.addAction(self.act_settings)
        self.addToolBar(tb)

    def _build_menu(self) -> None:
        file_menu = self.menuBar().addMenu("&Datei")
        file_menu.addAction(self.act_open_config)
        file_menu.addAction(self.act_settings)
        file_menu.addSeparator()
        file_menu.addAction(self.act_report)
        file_menu.addAction(self.act_csv)
        file_menu.addSeparator()
        file_menu.addAction(self.act_quit)
        run_menu = self.menuBar().addMenu("&Scan")
        for act in self.run_actions:
            run_menu.addAction(act)
        view_menu = self.menuBar().addMenu("&Ansicht")
        view_menu.addAction(self.act_dark)
        view_menu.addAction(self.act_fullscreen)

    def _build_statusbar(self) -> None:
        self.status = QLabel("Bereit")
        self.progress = QProgressBar()
        self.progress.setFixedWidth(220)
        self.progress.setVisible(False)
        self.cancel_button = QPushButton("Abbrechen")
        self.cancel_button.setVisible(False)
        self.cancel_button.clicked.connect(self.cancel)
        sb = self.statusBar()
        sb.addWidget(self.status, 1)
        sb.addPermanentWidget(self.progress)
        sb.addPermanentWidget(self.cancel_button)

    # ------------------------------------------------------------ window state

    def _restore_window(self) -> None:
        geometry = self.settings.value("geometry")
        if isinstance(geometry, QByteArray) and not geometry.isEmpty():
            self.restoreGeometry(geometry)
        else:
            self.resize(1280, 800)
        state = self.settings.value("window_state")
        if isinstance(state, QByteArray) and not state.isEmpty():
            self.restoreState(state)
        self.act_fullscreen.setChecked(self.isFullScreen())

    def closeEvent(self, event) -> None:
        if self.worker is not None:
            answer = QMessageBox.question(
                self, "Scan läuft", "Ein Vorgang läuft noch. Abbrechen und beenden?"
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self.cancel()
            if self.thread is not None:
                self.thread.wait(10000)
        self.settings.setValue("geometry", self.saveGeometry())
        self.settings.setValue("window_state", self.saveState())
        super().closeEvent(event)

    def toggle_fullscreen(self) -> None:
        if self.isFullScreen():
            self.showNormal()
        else:
            self.showFullScreen()
        self.act_fullscreen.setChecked(self.isFullScreen())

    def apply_theme(self, theme: str) -> None:
        theme = theme if theme in ("light", "dark") else "light"
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(stylesheet(theme))
        self.act_dark.setChecked(theme == "dark")
        self.settings.setValue("theme", theme)

    def _toggle_theme(self) -> None:
        self.apply_theme("dark" if self.act_dark.isChecked() else "light")

    # ------------------------------------------------------------ config

    def load_config(self, show_errors: bool = True) -> None:
        try:
            self.cfg = config.load_config(self.config_path)
        except ValueError as exc:
            self.cfg = None
            if show_errors:
                QMessageBox.warning(self, "Konfiguration", str(exc))
            self.set_status(
                "Keine gültige Konfiguration. Bitte unter Einstellungen Quellen anlegen."
            )
            self._update_actions()
            return
        self.set_status(f"Konfiguration: {self.config_path}")
        self.results.set_data(pipeline.load_findings(pipeline.workspace_dir(self.cfg)))
        self._update_actions()

    def choose_config(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Konfiguration öffnen", str(self.config_path.parent), "TOML (*.toml)"
        )
        if path:
            self.config_path = Path(path)
            self.settings.setValue("config_path", path)
            self.load_config()

    def open_settings(self) -> None:
        dialog = SettingsDialog(self.cfg, self.config_path, self)
        if dialog.exec() and dialog.result_config is not None:
            self.settings.setValue("config_path", str(self.config_path))
            self.load_config()

    # ------------------------------------------------------------ runs

    def _update_actions(self) -> None:
        busy = self.worker is not None
        for act in self.run_actions:
            act.setEnabled(not busy and self.cfg is not None)
        has_results = (
            self.cfg is not None and (pipeline.workspace_dir(self.cfg) / "findings.json").exists()
        )
        self.act_report.setEnabled(not busy and has_results)
        self.act_csv.setEnabled(not busy and has_results)
        self.act_settings.setEnabled(not busy)
        self.act_open_config.setEnabled(not busy)

    def set_status(self, text: str) -> None:
        self.status.setText(text)

    def append_log(self, text: str) -> None:
        self.log.appendPlainText(text)

    def start(self, task: str) -> None:
        if self.cfg is None or self.worker is not None:
            return
        self.log.clear()
        self.worker = PipelineWorker(task, self.cfg, self.limit.value())
        self.worker.log.connect(self.append_log)
        self.worker.phase.connect(lambda p: self.set_status(f"{p} …"))
        self.worker.progress.connect(self._on_progress)
        self.worker.succeeded.connect(self._on_success)
        self.worker.failed.connect(self._on_failure)
        self.worker.cancelled.connect(lambda: self.set_status("Abgebrochen."))
        self.worker.done.connect(self._on_done)
        self.progress.setRange(0, 0)
        self.progress.setVisible(True)
        self.cancel_button.setEnabled(True)
        self.cancel_button.setVisible(True)
        self._update_actions()
        self.thread = start_worker(self.worker, self)

    def cancel(self) -> None:
        if self.worker is not None:
            self.worker.cancel()
            self.cancel_button.setEnabled(False)
            self.set_status("Wird abgebrochen …")

    def _on_progress(self, done: int, total: int) -> None:
        if total > 0:
            self.progress.setRange(0, total)
            self.progress.setValue(done)

    def _on_success(self, data: object) -> None:
        if isinstance(data, dict):
            self.results.set_data(data)
            self.set_status(f"Fertig: {len(data['findings'])} Funde.")
        else:
            self.set_status("Repos geholt. Als Nächstes: Scannen.")

    def _on_failure(self, message: str) -> None:
        self.append_log(f"Fehler: {message}")
        self.set_status("Fehler, siehe Protokoll.")
        QMessageBox.warning(self, "Fehler", message)

    def _on_done(self) -> None:
        self.worker = None
        self.thread = None
        self.progress.setVisible(False)
        self.cancel_button.setVisible(False)
        self._update_actions()

    # ------------------------------------------------------------ exports

    def open_report(self) -> None:
        if self.cfg is None:
            return
        try:
            html_path, _ = pipeline.make_report(pipeline.workspace_dir(self.cfg))
        except ValueError as exc:
            QMessageBox.warning(self, "Bericht", str(exc))
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(html_path)))

    def export_csv(self) -> None:
        if self.cfg is None:
            return
        workspace = pipeline.workspace_dir(self.cfg)
        data = pipeline.load_findings(workspace)
        if data is None:
            return
        target, _ = QFileDialog.getSaveFileName(
            self, "CSV speichern", str(workspace / "deptective-funde.csv"), "CSV (*.csv)"
        )
        if target:
            write_csv(data, Path(target))
            self.set_status(f"CSV gespeichert: {target}")
