"""Light and dark Qt stylesheets plus shared colors."""

from __future__ import annotations

from PySide6.QtGui import QColor

SEVERITY_LABELS = {
    "CRITICAL": "Kritisch",
    "HIGH": "Hoch",
    "MEDIUM": "Mittel",
    "LOW": "Niedrig",
    "UNKNOWN": "Unbekannt",
}

# Badge colors with white text; chosen for sufficient contrast on both themes.
SEVERITY_COLORS = {
    "CRITICAL": QColor("#b3261e"),
    "HIGH": QColor("#b45309"),
    "MEDIUM": QColor("#8a6d00"),
    "LOW": QColor("#2f5fb3"),
    "UNKNOWN": QColor("#5f6368"),
}

_PALETTES = {
    "light": {
        "bg": "#ffffff",
        "panel": "#f6f7f9",
        "fg": "#202124",
        "muted": "#5f6368",
        "line": "#d9dce1",
        "accent": "#1a73e8",
        "select": "#d2e3fc",
        "select_fg": "#202124",
    },
    "dark": {
        "bg": "#17181a",
        "panel": "#202226",
        "fg": "#e8eaed",
        "muted": "#9aa0a6",
        "line": "#3a3d42",
        "accent": "#8ab4f8",
        "select": "#2d4a73",
        "select_fg": "#ffffff",
    },
}


def stylesheet(theme: str) -> str:
    c = _PALETTES.get(theme, _PALETTES["light"])
    return f"""
QWidget {{ background: {c["bg"]}; color: {c["fg"]}; font-size: 10pt; }}
QMainWindow::separator, QSplitter::handle {{ background: {c["line"]}; }}
QToolBar {{ background: {c["panel"]}; border: none; border-bottom: 1px solid {c["line"]};
    spacing: 6px; padding: 4px; }}
QToolButton {{ padding: 5px 10px; border-radius: 4px; }}
QToolButton:hover {{ background: {c["select"]}; color: {c["select_fg"]}; }}
QToolButton:disabled {{ color: {c["muted"]}; }}
QStatusBar {{ background: {c["panel"]}; border-top: 1px solid {c["line"]}; }}
QLabel#muted {{ color: {c["muted"]}; }}
QLabel#heading {{ font-size: 12pt; font-weight: 600; }}
QFrame#tile {{ background: {c["panel"]}; border: 1px solid {c["line"]}; border-radius: 6px; }}
QLabel#tileValue {{ font-size: 16pt; font-weight: 600; background: transparent; }}
QLabel#tileLabel {{ color: {c["muted"]}; background: transparent; }}
QTableView, QListWidget, QPlainTextEdit, QLineEdit {{
    background: {c["bg"]}; border: 1px solid {c["line"]}; border-radius: 4px;
    selection-background-color: {c["select"]}; selection-color: {c["select_fg"]}; }}
QTableView {{ gridline-color: {c["line"]}; alternate-background-color: {c["panel"]}; }}
QHeaderView::section {{ background: {c["panel"]}; color: {c["muted"]}; border: none;
    border-bottom: 1px solid {c["line"]}; padding: 4px 6px; font-weight: 600; }}
QLineEdit:focus {{ border-color: {c["accent"]}; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid {c["muted"]};
    border-radius: 3px; background: {c["bg"]}; }}
QCheckBox::indicator:checked {{ background: {c["accent"]}; border-color: {c["accent"]}; }}
QPushButton {{ background: {c["panel"]}; border: 1px solid {c["line"]}; border-radius: 4px;
    padding: 5px 12px; }}
QPushButton:hover {{ border-color: {c["accent"]}; }}
QPushButton:default {{ border-color: {c["accent"]}; }}
QProgressBar {{ border: 1px solid {c["line"]}; border-radius: 4px; text-align: center;
    background: {c["panel"]}; max-height: 14px; }}
QProgressBar::chunk {{ background: {c["accent"]}; border-radius: 3px; }}
QTabWidget::pane {{ border: 1px solid {c["line"]}; }}
QTabBar::tab {{ background: {c["panel"]}; padding: 6px 12px; border: 1px solid {c["line"]};
    border-bottom: none; }}
QTabBar::tab:selected {{ background: {c["bg"]}; }}
QGroupBox {{ border: 1px solid {c["line"]}; border-radius: 4px; margin-top: 10px; padding-top: 6px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 8px; color: {c["muted"]}; }}
"""
