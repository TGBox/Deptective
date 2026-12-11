import sys


def main() -> None:
    # With arguments (e.g. `Deptective run`), use the command line interface; otherwise start the GUI.
    if len(sys.argv) > 1:
        from src.cli import main as cli_main

        sys.exit(cli_main())

    from PySide6.QtWidgets import QApplication

    from src.gui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("Deptective")
    app.setOrganizationName("Deptective")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
