"""Command line: collect (fetch repos), scan, report, run (all steps in sequence)."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
import tomllib
import urllib.error
from datetime import UTC, datetime
from pathlib import Path

from src.core import clone, report, scan, sources


def load_config(path: Path) -> dict:
    if not path.exists():
        raise ValueError(
            f"Konfigurationsdatei {path} nicht gefunden. Lege sie an, z. B. mit "
            f"`Copy-Item deptective.example.toml {path}` (PowerShell) bzw. "
            f"`cp deptective.example.toml {path}`, und trage deine Quellen ein. "
            "Mit -c/--config kannst du einen anderen Pfad angeben."
        )
    try:
        with path.open("rb") as f:
            cfg = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"{path} ist kein gültiges TOML: {e}") from e
    if not cfg.get("sources"):
        raise SystemExit(f"{path}: keine [[sources]] konfiguriert")
    for i, s in enumerate(cfg["sources"]):
        s.setdefault("name", f"{s.get('type', 'quelle')}-{i}")
    names = [s["name"] for s in cfg["sources"]]
    if len(names) != len(set(names)):
        raise SystemExit(f"{path}: Quellen-Namen (name) müssen eindeutig sein")
    return cfg


def cmd_collect(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    workspace = Path(args.workspace or cfg.get("workspace", "./workspace")).resolve()
    workspace.mkdir(parents=True, exist_ok=True)

    print("Hole Repo-Listen …", file=sys.stderr)
    repos = sources.list_all(cfg["sources"])
    if args.only:
        repos = [r for r in repos if any(fnmatch.fnmatch(r.full_name, p) for p in args.only)]
    if args.limit:
        repos = repos[: args.limit]
    print(f"{len(repos)} Repos gefunden.", file=sys.stderr)

    if args.list:
        for r in repos:
            print(f"{r.source}\t{r.full_name}\t{r.default_branch or '-'}")
        return 0

    tokens = {s["name"]: os.environ[s["token_env"]] for s in cfg["sources"]}
    done = 0

    def progress(res: dict) -> None:
        nonlocal done
        done += 1
        mark = {"cloned": "+", "updated": "~", "skipped": "-", "error": "!"}[res["status"]]
        print(
            f"[{done}/{len(repos)}] {mark} {res['repo']}"
            + (f"  ({res['detail']})" if res.get("detail") else ""),
            file=sys.stderr,
        )

    results = clone.sync_all(workspace, repos, tokens, int(cfg.get("parallel", 8)), progress)

    by_name = {(r.source, r.full_name): r for r in repos}
    inventory = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "repos": [{**by_name[(res["source"], res["repo"])].to_dict(), **res} for res in results],
    }
    out = workspace / "inventory.json"
    out.write_text(json.dumps(inventory, indent=2, ensure_ascii=False), encoding="utf-8")

    counts: dict[str, int] = {}
    for res in results:
        counts[res["status"]] = counts.get(res["status"], 0) + 1
    print(f"Fertig: {counts}. Inventar: {out}", file=sys.stderr)
    return 1 if counts.get("error") else 0


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    workspace = Path(args.workspace or cfg.get("workspace", "./workspace")).resolve()
    inv_path = workspace / "inventory.json"
    if not inv_path.exists():
        raise ValueError(f"{inv_path} fehlt. Bitte zuerst `Deptective collect` ausführen.")
    inventory = json.loads(inv_path.read_text(encoding="utf-8"))
    repos = [r for r in inventory["repos"] if r.get("status") in ("cloned", "updated")]
    if args.only:
        repos = [r for r in repos if any(fnmatch.fnmatch(r["full_name"], p) for p in args.only)]
    if not repos:
        raise ValueError("Keine geklonten Repos zum Scannen gefunden.")

    scanner = scan.find_scanner(cfg.get("osv_scanner"))
    offline = args.offline or bool(cfg.get("offline", False))
    mode = "offline (lokale Datenbank)" if offline else "online (osv.dev)"
    print(f"Scanne {len(repos)} Repos, Modus: {mode} …", file=sys.stderr)

    def progress(start: int, n: int, total: int) -> None:
        print(f"  Repos {start + 1}–{start + n} von {total}", file=sys.stderr)

    findings, scanned, packages, warnings = scan.scan_repos(
        repos, workspace, scanner, offline, progress
    )

    repo_rows = []
    for r in repos:
        rid = f"{r['source']}:{r['full_name']}"
        own = [f for f in findings if f.source == r["source"] and f.repo == r["full_name"]]
        sev = {s: sum(1 for f in own if f.severity == s) for s in scan.SEVERITY_ORDER}
        repo_rows.append(
            {
                "source": r["source"],
                "repo": r["full_name"],
                "web_url": r.get("web_url", ""),
                "default_branch": r.get("default_branch"),
                "dependency_files": sorted(scanned.get(rid, [])),
                "checked": bool(scanned.get(rid)),
                "packages": len(packages.get(rid, ())),
                "findings": len(own),
                "by_severity": sev,
            }
        )

    out = workspace / "findings.json"
    out.write_text(
        json.dumps(
            {
                "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "mode": "offline" if offline else "online",
                "repos": repo_rows,
                "findings": [f.to_dict() for f in findings],
                "warnings": warnings,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    total = {s: sum(1 for f in findings if f.severity == s) for s in scan.SEVERITY_ORDER}
    unchecked = sum(1 for r in repo_rows if not r["checked"])
    print(
        f"Fertig: {len(findings)} Funde " + ", ".join(f"{k} {v}" for k, v in total.items() if v),
        file=sys.stderr,
    )
    if repo_rows and unchecked == len(repo_rows):
        print(
            "Achtung: In keinem Repo wurden Dependency-Dateien erkannt. Das ist ungewöhnlich, "
            "bitte workspace/raw/ und die Ausgabe von osv-scanner prüfen.",
            file=sys.stderr,
        )
    elif unchecked:
        print(
            f"{unchecked} Repos ohne erkannte Dependency-Dateien (z. B. C++ ohne Conan).",
            file=sys.stderr,
        )
    if warnings:
        print(f"{len(warnings)} Warnungen von osv-scanner, siehe findings.json.", file=sys.stderr)
    print(f"Ergebnis: {out}", file=sys.stderr)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    workspace = Path(args.workspace or cfg.get("workspace", "./workspace")).resolve()
    src = workspace / "findings.json"
    if not src.exists():
        raise ValueError(f"{src} fehlt. Bitte zuerst `Deptective scan` ausführen.")
    data = json.loads(src.read_text(encoding="utf-8"))
    html_path, csv_path = report.write_reports(data, workspace / "reports")
    print(f"Bericht: {html_path}\nCSV:     {csv_path}", file=sys.stderr)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    rc = cmd_collect(args)
    if rc not in (0, 1):  # 1 = some repos failed to clone, continue anyway
        return rc
    cmd_scan(args)
    cmd_report(args)
    return rc


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="Deptective", description="Dependency-Sicherheitsscan über alle Repos"
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="Repos von GitLab/GitHub auflisten und flach klonen")
    c.add_argument("-c", "--config", default="deptective.toml")
    c.add_argument("-w", "--workspace", help="überschreibt workspace aus der Config")
    c.add_argument(
        "--only",
        action="append",
        metavar="MUSTER",
        help="nur Repos, deren Name passt, z. B. 'team/*' (mehrfach möglich)",
    )
    c.add_argument("--limit", type=int, help="nur die ersten N Repos (für Testläufe)")
    c.add_argument("--list", action="store_true", help="nur auflisten, nichts klonen")
    c.set_defaults(func=cmd_collect)

    s = sub.add_parser("scan", help="geklonte Repos mit OSV-Scanner auf Schwachstellen prüfen")
    s.add_argument("-c", "--config", default="deptective.toml")
    s.add_argument("-w", "--workspace", help="überschreibt workspace aus der Config")
    s.add_argument("--only", action="append", metavar="MUSTER", help="nur passende Repos scannen")
    s.add_argument(
        "--offline",
        action="store_true",
        help="Schwachstellen-DB herunterladen (workspace/osv-db) und offline abgleichen",
    )
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="HTML-Bericht und CSV aus dem letzten Scan erzeugen")
    r.add_argument("-c", "--config", default="deptective.toml")
    r.add_argument("-w", "--workspace", help="überschreibt workspace aus der Config")
    r.set_defaults(func=cmd_report)

    a = sub.add_parser("run", help="collect + scan + report in einem Durchgang")
    a.add_argument("-c", "--config", default="deptective.toml")
    a.add_argument("-w", "--workspace", help="überschreibt workspace aus der Config")
    a.add_argument("--only", action="append", metavar="MUSTER", help="nur passende Repos")
    a.add_argument("--limit", type=int, help="nur die ersten N Repos (für Testläufe)")
    a.add_argument("--offline", action="store_true", help="lokale Schwachstellen-DB nutzen")
    a.set_defaults(func=cmd_run, list=False)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, scan.ScannerNotFound, RuntimeError) as e:
        print(f"Fehler: {e}", file=sys.stderr)
        return 2
    except urllib.error.HTTPError as e:
        hint = {
            401: "Token ungültig oder abgelaufen",
            403: "Token hat keine Berechtigung",
            404: "Gruppe/Org nicht gefunden oder kein Zugriff",
        }.get(e.code, "")
        print(
            f"Fehler: API antwortet {e.code} für {e.url}" + (f" ({hint})" if hint else ""),
            file=sys.stderr,
        )
        return 2
    except urllib.error.URLError as e:
        print(f"Fehler: Server nicht erreichbar: {e.reason}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
