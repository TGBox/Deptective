import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QMainWindow


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Deptective")
        self.resize(800, 600)
        label = QLabel("Hallo aus Deptective!", alignment=Qt.AlignmentFlag.AlignCenter)
        self.setCentralWidget(label)


def main() -> None:
    # With arguments (e.g. `Deptective run`), use the command line interface; otherwise start the GUI.
    if len(sys.argv) > 1:
        from src.cli import main as cli_main

        sys.exit(cli_main())

    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
