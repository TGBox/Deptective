import json
import os

import pytest

pytest.importorskip("PySide6.QtWidgets")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication
except ImportError as exc:  # e.g. missing libEGL on headless CI
    pytest.skip(f"Qt not usable: {exc}", allow_module_level=True)

from test_report import _data

from src.core import config, pipeline
from src.gui.main_window import MainWindow
from src.gui.settings_dialog import SettingsDialog
from src.gui.workers import PipelineWorker


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def qsettings(tmp_path):
    s = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    yield s
    s.clear()


def _write_cfg(tmp_path):
    path = tmp_path / "deptective.toml"
    config.save_config(
        {"workspace": str(tmp_path / "ws"), "sources": [{"type": "github", "name": "gh"}]}, path
    )
    return path


def test_main_window_without_config(app, tmp_path, qsettings):
    qsettings.setValue("config_path", str(tmp_path / "missing.toml"))
    win = MainWindow(qsettings)
    assert win.cfg is None
    assert not win.act_run.isEnabled()
    assert "Einstellungen" in win.status.text()


def test_main_window_shows_last_results(app, tmp_path, qsettings):
    qsettings.setValue("config_path", str(_write_cfg(tmp_path)))
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "findings.json").write_text(json.dumps(_data(ws)))
    win = MainWindow(qsettings)
    assert win.act_run.isEnabled() and win.act_report.isEnabled()
    view = win.results
    assert view.tiles["findings"].value.text() == "3"
    # first row is "Alle Repos", then the repo with the critical finding
    assert view.repo_proxy.index(0, 0).data() == "Alle Repos"
    assert view.repo_proxy.index(1, 0).data() == "org/web"
    assert view.finding_proxy.rowCount() == 3
    assert view.finding_proxy.index(0, 0).data() == "Kritisch"
    view.filter.setText("requests")
    assert view.finding_proxy.rowCount() == 2


def test_theme_and_fullscreen_toggle(app, tmp_path, qsettings):
    qsettings.setValue("config_path", str(tmp_path / "missing.toml"))
    win = MainWindow(qsettings)
    win.apply_theme("dark")
    assert qsettings.value("theme") == "dark" and win.act_dark.isChecked()
    assert "#17181a" in app.styleSheet()
    win.apply_theme("light")


def test_settings_dialog_saves_config_and_token(app, tmp_path, fake_keyring):
    path = tmp_path / "deptective.toml"
    dlg = SettingsDialog(None, path)
    dlg._add_source("github")
    dlg.groups.setText("org-a, org-b")
    dlg.token.setText("github_pat_123")
    dlg._save()
    assert dlg.result_config is not None
    saved = config.load_config(path)
    assert saved["sources"][0]["orgs"] == ["org-a", "org-b"]
    assert "github_pat_123" not in path.read_text()
    assert config.get_token({"name": "github"}) == "github_pat_123"


def test_settings_dialog_rename_moves_token(app, tmp_path, fake_keyring):
    path = _write_cfg(tmp_path)
    config.set_token("gh", "tok")
    dlg = SettingsDialog(config.load_config(path), path)
    dlg.name.setText("github-privat")
    dlg._save()
    assert config.get_token({"name": "github-privat"}) == "tok"
    assert config.get_token({"name": "gh"}) is None


def test_worker_reports_errors_in_german(app, tmp_path):
    cfg = {"workspace": str(tmp_path / "ws"), "sources": [{"type": "github", "name": "gh"}]}
    worker = PipelineWorker("scan", cfg)
    errors = []
    worker.failed.connect(errors.append)
    worker.run()
    assert errors and "inventory.json" in errors[0]


def test_worker_cancel(app, tmp_path, monkeypatch):
    cfg = {"workspace": str(tmp_path / "ws"), "sources": [{"type": "github", "name": "gh"}]}
    config.set_token("gh", "t")
    monkeypatch.setattr(pipeline.sources, "list_all", lambda cfgs: [])
    worker = PipelineWorker("collect", cfg)
    seen = []
    worker.cancelled.connect(lambda: seen.append("cancelled"))
    worker.cancel()
    worker.run()
    assert seen == ["cancelled"]


def test_finding_detail_shows_explanation_and_fix(app, tmp_path, qsettings):
    qsettings.setValue("config_path", str(_write_cfg(tmp_path)))
    ws = tmp_path / "ws"
    ws.mkdir()
    data = _data(ws)
    data["findings"][0]["cwes"] = ["CWE-79"]
    (ws / "findings.json").write_text(json.dumps(data))
    win = MainWindow(qsettings)
    view = win.results
    assert view.finding_proxy.index(0, 5).data() == "4.17.21"  # recommended version
    view.finding_table.selectRow(0)
    text = view.detail.toPlainText()
    assert "So behebst du es" in text and "npm install lodash@4.17.21" in text
