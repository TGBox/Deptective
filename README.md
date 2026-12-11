# Deptective

A python based repository auditing app to find packages with known vulnerabilities.

## Voraussetzungen

- Python 3.11+
- [uv](https://docs.astral.sh/uv/)
- Qt 6 (wird automatisch über uv installiert)

## Setup & Ausführung

```bash
uv sync

# GUI starten
uv run main
# oder:
uv run Deptective

# Tests ausführen
uv run test

# Standalone-Exe mit PyInstaller bauen
uv run build
```

## Oberfläche

`uv run Deptective` startet die GUI:

- **Einstellungen** (Strg+,): Quellen (GitHub/GitLab, Orgs/Gruppen), Arbeitsordner, Pfad zu
  OSV-Scanner und Online/Offline-Modus. Speichert `deptective.toml`. Tokens landen im
  Anmeldeinformationsspeicher des Betriebssystems (Windows: Anmeldeinformationsverwaltung,
  Eintrag „Deptective“), nie in der Datei.
- **Alles ausführen** (Strg+R), **Repos holen**, **Scannen**: laufen im Hintergrund mit
  Fortschritt, Protokoll und Abbrechen-Button. „Max. Repos“ begrenzt Testläufe.
- **Ergebnisse**: Kennzahlen, Repos nach Risiko, Funde mit Filter. Doppelklick auf einen Fund
  öffnet ihn auf osv.dev. **Bericht öffnen** (Strg+B) und **CSV exportieren**.
- **Ansicht**: dunkles/helles Design, Vollbild mit F11. Fenstergröße wird gespeichert.

Tokens aus Umgebungsvariablen (`token_env` in der Config) haben Vorrang vor gespeicherten.

## Repos scannen (Kommandozeile)

Mit Argumenten startet `Deptective` die Kommandozeile statt der GUI. Sie holt alle Repos aus GitLab
und GitHub, prüft deren Dependencies mit [OSV-Scanner](https://github.com/google/osv-scanner) gegen
bekannte Schwachstellen und erstellt einen HTML-Bericht plus CSV.

**Einmalig einrichten**

1. OSV-Scanner v2 von den [Releases](https://github.com/google/osv-scanner/releases) laden
   (z. B. `osv-scanner_windows_amd64.exe` als `osv-scanner.exe` in den PATH legen oder den Pfad
   in der Config unter `osv_scanner` eintragen).
2. `deptective.example.toml` nach `deptective.toml` kopieren und GitLab-URL, Gruppen bzw.
   GitHub-Orgs eintragen. `deptective.toml` und `workspace/` sind in `.gitignore`.
3. Tokens in der GUI unter Einstellungen hinterlegen oder als Umgebungsvariablen setzen (sie werden nie in Dateien gespeichert):
   - GitLab (`GITLAB_TOKEN`): Scopes `read_api` und `read_repository`
   - GitHub (`GITHUB_TOKEN`): Lesezugriff auf Inhalte und Metadaten

   PowerShell: `$env:GITLAB_TOKEN = "glpat-..."`

**Benutzen**

```bash
uv run Deptective collect --list      # nur anzeigen, welche Repos gefunden werden
uv run Deptective run --limit 5       # Testlauf: 5 Repos klonen, scannen, Bericht
uv run Deptective run                 # alle Repos
uv run Deptective scan --offline      # Schwachstellen-DB lokal laden statt osv.dev online
uv run Deptective report              # Bericht aus dem letzten Scan neu erzeugen
```

Ergebnisse liegen in `workspace/`: Klone unter `repos/`, Rohdaten unter `raw/`, `findings.json`
und die Berichte unter `reports/`.

Hinweise:
- Ist osv.dev nicht erreichbar, bricht der Scan ab, statt eine falsche Entwarnung zu liefern.
- Online werden nur Paketnamen und Versionen übertragen, kein Quellcode.
- C++ wird nur über Conan-Lockfiles (`conan.lock`) erkannt. Repos ohne erkannte Dependency-Dateien
  stehen im Bericht unter „Nicht prüfbar“.

## Framework

Dieses Projekt verwendet **PySide6**.

## Projektstruktur

```
Deptective/
├── src/
│   ├── __init__.py
│   ├── main.py          # Einstieg: GUI ohne Argumente, sonst CLI
│   ├── cli.py           # Kommandozeile (collect, scan, report, run)
│   ├── core/            # Logik ohne UI: config, sources, clone, scan, report, pipeline
│   ├── gui/             # PySide6-Oberfläche: Hauptfenster, Ergebnisse, Einstellungen, Worker
│   ├── build.py
│   └── tools.py
├── tests/
│   ├── fixtures/
│   └── test_*.py
├── pyproject.toml
└── README.md
```