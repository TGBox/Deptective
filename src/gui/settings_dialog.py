"""Dialog to edit deptective.toml and store access tokens in the OS credential store."""

from __future__ import annotations

import copy
from pathlib import Path

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from src.core import config

TYPE_LABELS = {"github": "GitHub", "gitlab": "GitLab"}


def _split_list(text: str) -> list[str]:
    return [part.strip() for part in text.replace(";", ",").split(",") if part.strip()]


def _path_row(edit: QLineEdit, pick) -> QWidget:
    row = QWidget()
    lay = QHBoxLayout(row)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.addWidget(edit, 1)
    btn = QPushButton("Auswählen …")
    btn.clicked.connect(pick)
    lay.addWidget(btn)
    return row


class SettingsDialog(QDialog):
    """Edits a copy of the config; ``result_config`` holds the saved version after accept()."""

    def __init__(self, cfg: dict | None, config_path: Path, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Einstellungen")
        self.resize(760, 560)
        self.config_path = config_path
        self.cfg = copy.deepcopy(cfg) if cfg else {**config.DEFAULTS, "sources": []}
        self.cfg.setdefault("sources", [])
        # Tokens typed in this dialog, keyed by the source dict's id(); written on save.
        self._new_tokens: dict[int, str] = {}
        self._original_names = {id(s): s.get("name") for s in self.cfg["sources"]}
        self._current: dict | None = None
        self.result_config: dict | None = None

        # ---- general
        self.workspace = QLineEdit(str(self.cfg.get("workspace", "./workspace")))
        self.scanner = QLineEdit(str(self.cfg.get("osv_scanner", "")))
        self.scanner.setPlaceholderText("leer = osv-scanner aus dem PATH")
        self.parallel = QSpinBox()
        self.parallel.setRange(1, 32)
        self.parallel.setValue(int(self.cfg.get("parallel", 8)))
        self.offline = QCheckBox("Offline-Modus: Schwachstellen-Datenbank lokal herunterladen")
        self.offline.setChecked(bool(self.cfg.get("offline", False)))

        general = QGroupBox("Allgemein")
        gf = QFormLayout(general)
        gf.addRow("Konfigurationsdatei", QLabel(str(config_path)))
        gf.addRow("Arbeitsordner", _path_row(self.workspace, self._pick_workspace))
        gf.addRow("OSV-Scanner", _path_row(self.scanner, self._pick_scanner))
        gf.addRow("Parallele Klone", self.parallel)
        gf.addRow("", self.offline)

        # ---- sources list
        self.source_list = QListWidget()
        self.source_list.currentRowChanged.connect(self._on_source_changed)
        add_github = QPushButton("+ GitHub")
        add_github.clicked.connect(lambda: self._add_source("github"))
        add_gitlab = QPushButton("+ GitLab")
        add_gitlab.clicked.connect(lambda: self._add_source("gitlab"))
        remove = QPushButton("Entfernen")
        remove.clicked.connect(self._remove_source)
        list_buttons = QHBoxLayout()
        for b in (add_github, add_gitlab, remove):
            list_buttons.addWidget(b)
        list_box = QVBoxLayout()
        list_box.addWidget(self.source_list, 1)
        list_box.addLayout(list_buttons)

        # ---- source editor
        self.type_combo = QComboBox()
        for key, label in TYPE_LABELS.items():
            self.type_combo.addItem(label, key)
        self.name = QLineEdit()
        self.url = QLineEdit()
        self.groups = QLineEdit()
        self.include_archived = QCheckBox("Archivierte Repos einbeziehen")
        self.include_forks = QCheckBox("Forks einbeziehen")
        self.token = QLineEdit()
        self.token.setEchoMode(QLineEdit.EchoMode.Password)
        self.token_state = QLabel()
        self.token_state.setObjectName("muted")
        self.token_hint = QLabel()
        self.token_hint.setObjectName("muted")
        self.token_hint.setWordWrap(True)
        self.url_label = QLabel()
        self.groups_label = QLabel()

        self.editor = QGroupBox("Quelle")
        ef = QFormLayout(self.editor)
        ef.addRow("Typ", self.type_combo)
        ef.addRow("Name", self.name)
        ef.addRow(self.url_label, self.url)
        ef.addRow(self.groups_label, self.groups)
        ef.addRow("", self.include_archived)
        ef.addRow("", self.include_forks)
        ef.addRow("Token", self.token)
        ef.addRow("", self.token_state)
        ef.addRow("", self.token_hint)
        self.type_combo.currentIndexChanged.connect(self._update_labels)

        sources_row = QHBoxLayout()
        sources_row.addLayout(list_box, 1)
        sources_row.addWidget(self.editor, 2)
        sources_box = QGroupBox("Quellen")
        sources_box.setLayout(sources_row)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText("Speichern")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Abbrechen")
        buttons.accepted.connect(self._save)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addWidget(general)
        layout.addWidget(sources_box, 1)
        layout.addWidget(buttons)

        for src in self.cfg["sources"]:
            self.source_list.addItem(self._label(src))
        if self.cfg["sources"]:
            self.source_list.setCurrentRow(0)
        else:
            self.editor.setEnabled(False)
            self._update_labels()

    # ------------------------------------------------------------ helpers

    @staticmethod
    def _label(src: dict) -> str:
        return f"{TYPE_LABELS.get(src.get('type'), '?')}: {src.get('name', '')}"

    def _pick_workspace(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Arbeitsordner wählen", self.workspace.text())
        if path:
            self.workspace.setText(path)

    def _pick_scanner(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "osv-scanner auswählen", self.scanner.text())
        if path:
            self.scanner.setText(path)

    def _update_labels(self) -> None:
        kind = self.type_combo.currentData()
        if kind == "gitlab":
            self.url_label.setText("GitLab-URL")
            self.url.setPlaceholderText("https://gitlab.example.de")
            self.groups_label.setText("Gruppen")
            self.groups.setPlaceholderText("kommagetrennt; leer = alle Projekte mit Mitgliedschaft")
            self.include_forks.setVisible(False)
            self.token_hint.setText("Personal Access Token mit read_api und read_repository.")
        else:
            self.url_label.setText("API-URL")
            self.url.setPlaceholderText("https://api.github.com (nur bei GitHub Enterprise ändern)")
            self.groups_label.setText("Organisationen")
            self.groups.setPlaceholderText(
                "kommagetrennt; leer = alle Repos, auf die das Token Zugriff hat"
            )
            self.include_forks.setVisible(True)
            self.token_hint.setText(
                "Fine-grained Token: Repository access „All repositories“, "
                "Permissions Contents und Metadata jeweils Read-only."
            )

    def _add_source(self, kind: str) -> None:
        self._store_current()
        existing = {s["name"] for s in self.cfg["sources"]}
        name, n = kind, 2
        while name in existing:
            name, n = f"{kind}-{n}", n + 1
        src = {"type": kind, "name": name}
        self.cfg["sources"].append(src)
        self.source_list.addItem(self._label(src))
        self.source_list.setCurrentRow(len(self.cfg["sources"]) - 1)

    def _remove_source(self) -> None:
        row = self.source_list.currentRow()
        if row < 0:
            return
        self._current = None
        src = self.cfg["sources"].pop(row)
        self._new_tokens.pop(id(src), None)
        self.source_list.takeItem(row)
        if not self.cfg["sources"]:
            self.editor.setEnabled(False)

    def _on_source_changed(self, row: int) -> None:
        self._store_current()
        if row < 0 or row >= len(self.cfg["sources"]):
            self._current = None
            return
        src = self.cfg["sources"][row]
        self._current = src
        self.editor.setEnabled(True)
        self.type_combo.setCurrentIndex(max(0, self.type_combo.findData(src.get("type"))))
        self.name.setText(src.get("name", ""))
        url_key = "url" if src.get("type") == "gitlab" else "api_url"
        self.url.setText(src.get(url_key, ""))
        list_key = "groups" if src.get("type") == "gitlab" else "orgs"
        self.groups.setText(", ".join(src.get(list_key, [])))
        self.include_archived.setChecked(bool(src.get("include_archived", False)))
        self.include_forks.setChecked(bool(src.get("include_forks", False)))
        self.token.clear()
        stored = config.get_token({**src, "name": self._original_names.get(id(src), src["name"])})
        if id(src) in self._new_tokens:
            self.token_state.setText("Neues Token wird beim Speichern hinterlegt.")
        elif stored:
            self.token_state.setText("Token ist hinterlegt. Leer lassen, um es zu behalten.")
        else:
            self.token_state.setText("Noch kein Token hinterlegt.")
        self._update_labels()

    def _store_current(self) -> None:
        src = self._current
        if src is None:
            return
        kind = self.type_combo.currentData()
        src["type"] = kind
        src["name"] = self.name.text().strip() or kind
        for key in ("url", "api_url", "groups", "orgs", "include_forks"):
            src.pop(key, None)
        url = self.url.text().strip()
        if kind == "gitlab":
            src["url"] = url
            src["groups"] = _split_list(self.groups.text())
        else:
            if url:
                src["api_url"] = url
            src["orgs"] = _split_list(self.groups.text())
            src["include_forks"] = self.include_forks.isChecked()
        src["include_archived"] = self.include_archived.isChecked()
        if self.token.text().strip():
            self._new_tokens[id(src)] = self.token.text().strip()
        row = self.cfg["sources"].index(src) if src in self.cfg["sources"] else -1
        if row >= 0:
            self.source_list.item(row).setText(self._label(src))

    # ------------------------------------------------------------ save

    def _save(self) -> None:
        self._store_current()
        cfg = self.cfg
        cfg["workspace"] = self.workspace.text().strip() or "./workspace"
        scanner = self.scanner.text().strip()
        if scanner:
            cfg["osv_scanner"] = scanner
        else:
            cfg.pop("osv_scanner", None)
        cfg["parallel"] = self.parallel.value()
        cfg["offline"] = self.offline.isChecked()
        # Keep sources last so they serialize after the top-level keys.
        cfg["sources"] = cfg.pop("sources")
        try:
            config.save_config(cfg, self.config_path)
            for src in cfg["sources"]:
                old_name = self._original_names.get(id(src))
                new_token = self._new_tokens.get(id(src))
                if old_name and old_name != src["name"] and not new_token:
                    # Renamed source: move the stored token to the new name.
                    new_token = config.get_token({"name": old_name})
                if new_token:
                    config.set_token(src["name"], new_token)
                if old_name and old_name != src["name"]:
                    config.set_token(old_name, None)
            removed = set(self._original_names.values()) - {s["name"] for s in cfg["sources"]}
            for name in removed:
                if name:
                    config.set_token(name, None)
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Speichern nicht möglich", str(exc))
            return
        except Exception as exc:  # noqa: BLE001 - keyring backends raise their own errors
            QMessageBox.warning(
                self, "Token konnte nicht gespeichert werden", f"{type(exc).__name__}: {exc}"
            )
            return
        self.result_config = cfg
        self.accept()
