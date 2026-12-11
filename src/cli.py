"""Command line: collect (fetch repos), scan, report, run (all steps in sequence)."""

from __future__ import annotations

import argparse
import sys
import urllib.error
from pathlib import Path

from src.core import config, pipeline, scan


def _log(msg: str) -> None:
    print(msg, file=sys.stderr)


def _setup(args: argparse.Namespace) -> tuple[dict, Path]:
    cfg = config.load_config(Path(args.config))
    return cfg, pipeline.workspace_dir(cfg, args.workspace)


def cmd_collect(args: argparse.Namespace) -> int:
    cfg, workspace = _setup(args)
    if args.list:
        repos = pipeline.list_repos(cfg, args.only, args.limit)
        _log(f"{len(repos)} Repos gefunden.")
        for r in repos:
            print(f"{r.source}\t{r.full_name}\t{r.default_branch or '-'}")
        return 0
    inventory = pipeline.collect(cfg, workspace, args.only, args.limit, log=_log)
    _log(f"Inventar: {workspace / 'inventory.json'}")
    return 1 if any(r["status"] == "error" for r in inventory["repos"]) else 0


def cmd_scan(args: argparse.Namespace) -> int:
    cfg, workspace = _setup(args)
    pipeline.run_scan(cfg, workspace, args.only, True if args.offline else None, log=_log)
    _log(f"Ergebnis: {workspace / 'findings.json'}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    _, workspace = _setup(args)
    html_path, csv_path = pipeline.make_report(workspace)
    _log(f"Bericht: {html_path}\nCSV:     {csv_path}")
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
