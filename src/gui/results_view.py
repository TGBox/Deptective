"""Overview tiles, repo list and findings table for a scan result."""

from __future__ import annotations

from PySide6.QtCore import QSortFilterProxyModel, Qt, QUrl
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QSplitter,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from src.core.report import format_time, vuln_url
from src.core.scan import SEVERITY_ORDER
from src.gui.theme import SEVERITY_COLORS, SEVERITY_LABELS

ALL_REPOS = "__all__"
REPO_KEY_ROLE = Qt.ItemDataRole.UserRole + 1
URL_ROLE = Qt.ItemDataRole.UserRole + 2
SORT_ROLE = Qt.ItemDataRole.UserRole + 3

REPO_COLUMNS = ["Repo", "Quelle", "Kritisch", "Hoch", "Mittel", "Niedrig", "Pakete", "Status"]
FINDING_COLUMNS = [
    "Schweregrad",
    "CVSS",
    "ID",
    "Paket",
    "Version",
    "Behoben in",
    "Repo",
    "Datei",
    "Beschreibung",
]


def _item(text: object = "", sort: object | None = None) -> QStandardItem:
    item = QStandardItem("" if text is None else str(text))
    item.setEditable(False)
    item.setData(sort if sort is not None else text, SORT_ROLE)
    return item


def _severity_item(severity: str) -> QStandardItem:
    item = _item(SEVERITY_LABELS[severity], SEVERITY_ORDER.index(severity))
    item.setBackground(QBrush(SEVERITY_COLORS[severity]))
    item.setForeground(QBrush(QColor("#ffffff")))
    item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
    return item


class _Tile(QFrame):
    def __init__(self, label: str):
        super().__init__()
        self.setObjectName("tile")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 6, 10, 6)
        self.value = QLabel("–")
        self.value.setObjectName("tileValue")
        caption = QLabel(label)
        caption.setObjectName("tileLabel")
        lay.addWidget(self.value)
        lay.addWidget(caption)

    def set(self, value: object, color: QColor | None = None) -> None:
        self.value.setText(str(value))
        self.value.setStyleSheet(f"color: {color.name()};" if color and value else "")


class ResultsView(QWidget):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._data: dict | None = None

        self.meta = QLabel("Noch kein Scan vorhanden.")
        self.meta.setObjectName("muted")

        tiles_row = QHBoxLayout()
        self.tiles = {
            "affected": _Tile("Repos mit Funden"),
            "findings": _Tile("Funde gesamt"),
            **{s: _Tile(SEVERITY_LABELS[s]) for s in SEVERITY_ORDER[:4]},
            "packages": _Tile("geprüfte Pakete"),
            "unchecked": _Tile("nicht prüfbar"),
        }
        for tile in self.tiles.values():
            tiles_row.addWidget(tile)

        # repos
        self.repo_model = QStandardItemModel(0, len(REPO_COLUMNS), self)
        self.repo_model.setHorizontalHeaderLabels(REPO_COLUMNS)
        self.repo_proxy = QSortFilterProxyModel(self)
        self.repo_proxy.setSourceModel(self.repo_model)
        self.repo_proxy.setSortRole(SORT_ROLE)
        self.repo_table = self._make_table(self.repo_proxy)
        self.repo_table.selectionModel().currentRowChanged.connect(self._on_repo_selected)

        # findings
        self.finding_model = QStandardItemModel(0, len(FINDING_COLUMNS), self)
        self.finding_model.setHorizontalHeaderLabels(FINDING_COLUMNS)
        self.finding_proxy = QSortFilterProxyModel(self)
        self.finding_proxy.setSourceModel(self.finding_model)
        self.finding_proxy.setSortRole(SORT_ROLE)
        self.finding_proxy.setFilterKeyColumn(-1)
        self.finding_proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.finding_table = self._make_table(self.finding_proxy)
        self.finding_table.doubleClicked.connect(self._open_vuln)
        self.finding_table.setToolTip("Doppelklick öffnet die Schwachstelle auf osv.dev")

        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Funde filtern nach Paket, CVE, Datei …")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self.finding_proxy.setFilterFixedString)
        self.findings_title = QLabel("Funde")
        self.findings_title.setObjectName("heading")

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        head = QHBoxLayout()
        head.addWidget(self.findings_title)
        head.addStretch()
        head.addWidget(self.filter, 1)
        rl.addLayout(head)
        rl.addWidget(self.finding_table)

        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        repos_title = QLabel("Repos nach Risiko")
        repos_title.setObjectName("heading")
        ll.addWidget(repos_title)
        ll.addWidget(self.repo_table)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.addWidget(left)
        split.addWidget(right)
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 1)
        split.setSizes([620, 780])

        layout = QVBoxLayout(self)
        layout.addWidget(self.meta)
        layout.addLayout(tiles_row)
        layout.addWidget(split, 1)

    @staticmethod
    def _make_table(model: QSortFilterProxyModel) -> QTableView:
        table = QTableView()
        table.setModel(model)
        table.setSortingEnabled(True)
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setStretchLastSection(True)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        return table

    # ------------------------------------------------------------ data

    def set_data(self, data: dict | None) -> None:
        self._data = data
        self.repo_model.removeRows(0, self.repo_model.rowCount())
        self.finding_model.removeRows(0, self.finding_model.rowCount())
        if not data:
            self.meta.setText("Noch kein Scan vorhanden.")
            for tile in self.tiles.values():
                tile.set("–")
            return

        repos, findings = data["repos"], data["findings"]
        mode = "lokale Datenbank" if data.get("mode") == "offline" else "osv.dev, online"
        self.meta.setText(
            f"Letzter Scan: {format_time(data.get('generated_at'))} · Datenquelle: OSV ({mode}) · "
            f"{len(repos)} Repos"
        )
        self.tiles["affected"].set(sum(1 for r in repos if r["findings"]))
        self.tiles["findings"].set(len(findings))
        for s in SEVERITY_ORDER[:4]:
            self.tiles[s].set(
                sum(1 for f in findings if f["severity"] == s),
                SEVERITY_COLORS[s] if s in ("CRITICAL", "HIGH") else None,
            )
        self.tiles["packages"].set(sum(r.get("packages", 0) for r in repos))
        self.tiles["unchecked"].set(sum(1 for r in repos if not r["checked"]))

        all_item = _item("Alle Repos", "")
        all_item.setData(ALL_REPOS, REPO_KEY_ROLE)
        row = [all_item, _item("", "")]
        row += [_item(sum(r["by_severity"].get(s, 0) for r in repos)) for s in SEVERITY_ORDER[:4]]
        row += [_item(sum(r.get("packages", 0) for r in repos)), _item("", "")]
        self.repo_model.appendRow(row)

        for r in repos:
            key = f"{r['source']}:{r['repo']}"
            name = _item(r["repo"], r["repo"].lower())
            name.setData(key, REPO_KEY_ROLE)
            status = "geprüft" if r["checked"] else "nicht prüfbar"
            status_item = _item(status)
            if not r["checked"]:
                status_item.setForeground(QBrush(SEVERITY_COLORS["UNKNOWN"]))
            cells = [name, _item(r["source"])]
            for s in SEVERITY_ORDER[:4]:
                cells.append(_item(r["by_severity"].get(s, 0)))
            cells += [_item(r.get("packages", 0)), status_item]
            self.repo_model.appendRow(cells)

        # Sort by criticality, keep "Alle Repos" first by giving it the highest counts.
        for col in (2, 3):
            self.repo_model.item(0, col).setData(10**9, SORT_ROLE)
        self.repo_table.sortByColumn(3, Qt.SortOrder.DescendingOrder)
        self.repo_table.sortByColumn(2, Qt.SortOrder.DescendingOrder)
        self.repo_table.resizeColumnsToContents()
        self.repo_table.selectRow(0)
        self._show_findings(ALL_REPOS)

    def _on_repo_selected(self, current, _previous) -> None:
        if not current.isValid():
            return
        src = self.repo_proxy.mapToSource(current)
        key = self.repo_model.item(src.row(), 0).data(REPO_KEY_ROLE)
        self._show_findings(key)

    def _show_findings(self, key: str) -> None:
        self.finding_model.removeRows(0, self.finding_model.rowCount())
        if not self._data:
            return
        if key == ALL_REPOS:
            selected = self._data["findings"]
            self.findings_title.setText(f"Funde ({len(selected)})")
        else:
            selected = [f for f in self._data["findings"] if f"{f['source']}:{f['repo']}" == key]
            self.findings_title.setText(f"Funde in {key.split(':', 1)[1]} ({len(selected)})")
        for f in selected:
            id_item = _item(f["vuln_id"])
            id_item.setData(vuln_url(f["vuln_id"]), URL_ROLE)
            id_item.setForeground(QBrush(QColor("#1a73e8")))
            cvss = f.get("cvss")
            self.finding_model.appendRow(
                [
                    _severity_item(f["severity"]),
                    _item("" if cvss is None else cvss, -1 if cvss is None else cvss),
                    id_item,
                    _item(f"{f['package']} ({f['ecosystem']})", f["package"].lower()),
                    _item(f["version"]),
                    _item(", ".join(f["fixed_versions"]) or "kein Fix bekannt"),
                    _item(f["repo"]),
                    _item(f["file"]),
                    _item(f["summary"]),
                ]
            )
        self.finding_table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        self.finding_table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.finding_table.resizeColumnsToContents()
        self.finding_table.setColumnWidth(8, 400)

    def _open_vuln(self, index) -> None:
        src = self.finding_proxy.mapToSource(index)
        url = self.finding_model.item(src.row(), 2).data(URL_ROLE)
        if url:
            QDesktopServices.openUrl(QUrl(url))
