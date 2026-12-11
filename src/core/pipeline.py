"""Collect, scan and report as reusable steps for the CLI and the GUI.

Each step reports human-readable progress through a ``log`` callback, numeric progress through
``progress(done, total)`` and checks ``cancel()`` regularly. No UI code lives here.
"""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from src.core import clone, config, report, scan, sources
from src.core.scan import Cancelled

LogFn = Callable[[str], None]
ProgressFn = Callable[[int, int], None]
CancelFn = Callable[[], bool]

__all__ = ["Cancelled", "collect", "list_repos", "load_findings", "make_report", "run_scan"]


def _noop_log(_: str) -> None:
    pass


def _never() -> bool:
    return False


def workspace_dir(cfg: dict, override: str | Path | None = None) -> Path:
    return Path(override or cfg.get("workspace", "./workspace")).resolve()


def _matches(name: str, only: list[str] | None) -> bool:
    return not only or any(fnmatch.fnmatch(name, p) for p in only)


def list_repos(
    cfg: dict, only: list[str] | None = None, limit: int | None = None
) -> list[sources.Repo]:
    repos = [r for r in sources.list_all(cfg["sources"]) if _matches(r.full_name, only)]
    return repos[:limit] if limit else repos


def collect(
    cfg: dict,
    workspace: Path,
    only: list[str] | None = None,
    limit: int | None = None,
    log: LogFn = _noop_log,
    progress: ProgressFn | None = None,
    cancel: CancelFn = _never,
) -> dict:
    """List and shallow-clone all repos. Writes and returns inventory.json."""
    workspace.mkdir(parents=True, exist_ok=True)
    log("Hole Repo-Listen …")
    repos = list_repos(cfg, only, limit)
    log(f"{len(repos)} Repos gefunden.")
    if cancel():
        raise Cancelled()

    tokens = {s["name"]: config.require_token(s) for s in cfg["sources"]}
    done = 0
    marks = {"cloned": "+", "updated": "~", "skipped": "-", "error": "!"}

    def on_result(res: dict) -> None:
        nonlocal done
        done += 1
        detail = f"  ({res['detail']})" if res.get("detail") else ""
        log(f"[{done}/{len(repos)}] {marks[res['status']]} {res['repo']}{detail}")
        if progress:
            progress(done, len(repos))

    results = clone.sync_all(
        workspace, repos, tokens, int(cfg.get("parallel", 8)), on_result, cancel
    )
    if cancel():
        raise Cancelled()

    by_name = {(r.source, r.full_name): r for r in repos}
    inventory = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "repos": [{**by_name[(res["source"], res["repo"])].to_dict(), **res} for res in results],
    }
    (workspace / "inventory.json").write_text(
        json.dumps(inventory, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    counts: dict[str, int] = {}
    for res in results:
        counts[res["status"]] = counts.get(res["status"], 0) + 1
    log("Klonen fertig: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    return inventory


def run_scan(
    cfg: dict,
    workspace: Path,
    only: list[str] | None = None,
    offline: bool | None = None,
    log: LogFn = _noop_log,
    progress: ProgressFn | None = None,
    cancel: CancelFn = _never,
) -> dict:
    """Scan the cloned repos from inventory.json. Writes and returns findings.json."""
    inv_path = workspace / "inventory.json"
    if not inv_path.exists():
        raise ValueError(f"{inv_path} fehlt. Bitte zuerst die Repos holen (collect).")
    inventory = json.loads(inv_path.read_text(encoding="utf-8"))
    repos = [
        r
        for r in inventory["repos"]
        if r.get("status") in ("cloned", "updated") and _matches(r["full_name"], only)
    ]
    if not repos:
        raise ValueError("Keine geklonten Repos zum Scannen gefunden.")

    scanner = scan.find_scanner(cfg.get("osv_scanner"))
    offline = bool(cfg.get("offline", False)) if offline is None else offline
    mode = "offline (lokale Datenbank)" if offline else "online (osv.dev)"
    log(f"Scanne {len(repos)} Repos, Modus: {mode} …")

    def on_batch(start: int, n: int, total: int) -> None:
        log(f"  Repos {start + 1}–{start + n} von {total}")
        if progress:
            progress(start, total)

    findings, scanned, packages, warnings = scan.scan_repos(
        repos, workspace, scanner, offline, on_batch, cancel
    )
    if progress:
        progress(len(repos), len(repos))

    repo_rows = []
    for r in repos:
        rid = f"{r['source']}:{r['full_name']}"
        own = [f for f in findings if f.source == r["source"] and f.repo == r["full_name"]]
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
                "by_severity": {
                    s: sum(1 for f in own if f.severity == s) for s in scan.SEVERITY_ORDER
                },
            }
        )

    data = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "mode": "offline" if offline else "online",
        "repos": repo_rows,
        "findings": [f.to_dict() for f in findings],
        "warnings": warnings,
    }
    (workspace / "findings.json").write_text(
        json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    total = {s: sum(1 for f in findings if f.severity == s) for s in scan.SEVERITY_ORDER}
    unchecked = sum(1 for r in repo_rows if not r["checked"])
    log(
        f"Scan fertig: {len(findings)} Funde "
        + ", ".join(f"{report.LABEL_DE[k]} {v}" for k, v in total.items() if v)
    )
    if repo_rows and unchecked == len(repo_rows):
        log(
            "Achtung: In keinem Repo wurden Dependency-Dateien erkannt. Das ist ungewöhnlich, "
            "bitte workspace/raw/ und die Ausgabe von osv-scanner prüfen."
        )
    elif unchecked:
        log(f"{unchecked} Repos ohne erkannte Dependency-Dateien (z. B. C++ ohne Conan).")
    if warnings:
        log(f"{len(warnings)} Warnungen von osv-scanner, siehe findings.json.")
    return data


def load_findings(workspace: Path) -> dict | None:
    path = workspace / "findings.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def make_report(workspace: Path, data: dict | None = None) -> tuple[Path, Path]:
    data = data or load_findings(workspace)
    if data is None:
        raise ValueError(f"{workspace / 'findings.json'} fehlt. Bitte zuerst scannen.")
    return report.write_reports(data, workspace / "reports")
