"""Scan cloned repositories with OSV-Scanner and normalize the findings.

Default: online against osv.dev (always current).
Optional (offline): download the vulnerability database locally and match offline.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

# OSV-Scanner exit codes: 0 = no findings, 1 = findings, 128 = no packages found
_OK_EXIT = {0, 1, 128}
BATCH_SIZE = 40  # repos per osv-scanner call (command line length is limited on Windows)

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


@dataclass
class Finding:
    repo: str
    source: str
    file: str  # lock/manifest file path relative to the repo
    ecosystem: str
    package: str
    version: str
    vuln_id: str  # CVE preferred, else GHSA/PYSEC/...
    ids: list[str]
    summary: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    cvss: float | None
    fixed_versions: list[str] = field(default_factory=list)
    details: str = ""  # longer advisory text (trimmed)
    cwes: list[str] = field(default_factory=list)  # e.g. ["CWE-79"]
    references: list[str] = field(default_factory=list)  # advisory/fix links
    published: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class ScannerNotFound(RuntimeError):
    pass


class Cancelled(Exception):
    """Raised when the user cancelled a running operation."""


def find_scanner(configured: str | None = None) -> str:
    candidate = configured or shutil.which("osv-scanner")
    if not candidate or not Path(candidate).exists() and not shutil.which(candidate):
        raise ScannerNotFound(
            "osv-scanner nicht gefunden. Herunterladen von "
            "https://github.com/google/osv-scanner/releases (eine einzelne Datei), "
            'in den PATH legen oder in deptective.toml `osv_scanner = "Pfad"` setzen.'
        )
    return candidate


def build_command(scanner: str, paths: list[str], offline: bool) -> list[str]:
    # --all-packages: without it, files without vulnerable packages are missing from the JSON,
    # so clean repos would look unchecked.
    # --no-ignore: the workspace usually lies inside a git repo that ignores it (e.g. the
    # Deptective checkout), which would make osv-scanner skip every clone.
    cmd = [
        scanner,
        "scan",
        "source",
        "--recursive",
        "--format",
        "json",
        "--allow-no-lockfiles",
        "--all-packages",
        "--no-ignore",
    ]
    if offline:
        # downloads the DB for the detected ecosystems and matches locally
        cmd += ["--offline-vulnerabilities", "--download-offline-databases"]
    return cmd + ["--"] + paths


def run_scanner(
    scanner: str, paths: list[str], offline: bool, db_dir: Path | None, cancel=None
) -> tuple[dict, str]:
    env = dict(os.environ)
    if db_dir:
        db_dir.mkdir(parents=True, exist_ok=True)
        env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(db_dir)
    proc = subprocess.Popen(
        build_command(scanner, paths, offline),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    while True:
        try:
            stdout, stderr = proc.communicate(timeout=0.5)
            break
        except subprocess.TimeoutExpired:
            if cancel and cancel():
                proc.kill()
                proc.communicate()
                raise Cancelled()
    stderr = stderr or ""
    try:
        data = json.loads(stdout) if stdout.strip() else {"results": []}
    except json.JSONDecodeError:
        raise RuntimeError(
            f"osv-scanner lieferte kein JSON (Exit {proc.returncode}):\n{stderr[-2000:]}"
        )
    if "vulnmatch" in stderr and "Error" in stderr:
        # Vulnerability matching failed (e.g. osv.dev unreachable). The result would be a
        # false all-clear, so fail hard.
        detail = next((l for l in stderr.splitlines() if "vulnmatch" in l), "")[:500]
        raise RuntimeError(
            "Schwachstellen-Abgleich fehlgeschlagen, Ergebnis wäre unvollständig. "
            "Netzwerk/Proxy prüfen oder `--offline` nutzen.\n" + detail
        )
    if proc.returncode not in _OK_EXIT and not data.get("results"):
        # Other exit codes can also occur on partial errors; only fail if nothing came back.
        raise RuntimeError(
            f"osv-scanner fehlgeschlagen (Exit {proc.returncode}):\n{stderr[-2000:]}"
        )
    return data, stderr


# ---------------------------------------------------------------- normalization


def cvss_to_label(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


_DB_SEVERITY = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}


def _preferred_id(ids: list[str]) -> str:
    for prefix in ("CVE-", "GHSA-"):
        for i in ids:
            if i.startswith(prefix):
                return i
    return ids[0] if ids else "?"


def _fixed_versions(vulns: list[dict], pkg_name: str, ecosystem: str) -> list[str]:
    fixed: list[str] = []
    for v in vulns:
        for aff in v.get("affected", []):
            p = aff.get("package", {})
            if p.get("name", "").lower() != pkg_name.lower():
                continue
            if (
                ecosystem
                and p.get("ecosystem")
                and p["ecosystem"].split(":")[0] != ecosystem.split(":")[0]
            ):
                continue
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev and ev["fixed"] not in fixed:
                        fixed.append(ev["fixed"])
    return fixed


MAX_DETAILS = 1500
_REF_PRIORITY = {"ADVISORY": 0, "FIX": 1, "WEB": 2, "REPORT": 3, "ARTICLE": 4}


def _details(vulns: list[dict]) -> str:
    text = max(((v.get("details") or "").strip() for v in vulns), key=len, default="")
    return text if len(text) <= MAX_DETAILS else text[:MAX_DETAILS].rsplit(" ", 1)[0] + " …"


def _cwes(vulns: list[dict]) -> list[str]:
    out: list[str] = []
    for v in vulns:
        for cwe in (v.get("database_specific") or {}).get("cwe_ids") or []:
            if cwe not in out:
                out.append(cwe)
    return out


def _references(vulns: list[dict], limit: int = 5) -> list[str]:
    refs = [r for v in vulns for r in v.get("references") or [] if r.get("url")]
    refs.sort(key=lambda r: _REF_PRIORITY.get(r.get("type", ""), 9))
    urls: list[str] = []
    for r in refs:
        if r["url"] not in urls:
            urls.append(r["url"])
    return urls[:limit]


def _db_severity(vulns: list[dict]) -> str:
    best = "UNKNOWN"
    for v in vulns:
        label = _DB_SEVERITY.get(
            str((v.get("database_specific") or {}).get("severity", "")).upper()
        )
        if label and SEVERITY_ORDER.index(label) < SEVERITY_ORDER.index(best):
            best = label
    return best


def _repo_key(repo: dict, repos_root: Path) -> str:
    rel = Path(repo["path"]).resolve().relative_to(repos_root.resolve())
    return "repos/" + rel.as_posix().strip("/") + "/"


def match_repo(source_path: str, keys: dict[str, dict]) -> tuple[dict, str] | None:
    """Map a file reported by osv-scanner to its repo (longest match wins)."""
    norm = "/" + source_path.replace("\\", "/").lstrip("/")
    best = None
    for key, repo in keys.items():
        idx = norm.find("/" + key)
        if idx >= 0 and (best is None or len(key) > len(best[0])):
            best = (key, repo, norm[idx + 1 + len(key) :])
    return (best[1], best[2]) if best else None


def normalize(
    osv_json: dict, repos: list[dict], repos_root: Path
) -> tuple[list[Finding], dict[str, set], dict[str, set]]:
    """Convert OSV JSON into Finding objects.

    Also returns the scanned files and the detected packages per repo.
    """
    keys = {_repo_key(r, repos_root): r for r in repos}
    findings: list[Finding] = []
    scanned_files: dict[str, set] = {}
    packages: dict[str, set] = {}
    for result in osv_json.get("results") or []:
        src_path = (result.get("source") or {}).get("path", "")
        hit = match_repo(src_path, keys)
        if not hit:
            continue
        repo, rel_file = hit
        rid = f"{repo['source']}:{repo['full_name']}"
        scanned_files.setdefault(rid, set()).add(rel_file)
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            packages.setdefault(rid, set()).add(
                (info.get("ecosystem", ""), info.get("name", ""), info.get("version", ""))
            )
            vulns = pkg.get("vulnerabilities") or []
            by_id = {v.get("id"): v for v in vulns}
            groups = pkg.get("groups") or [
                {"ids": [v["id"]], "aliases": v.get("aliases", [])} for v in vulns
            ]
            for g in groups:
                ids = list(dict.fromkeys((g.get("ids") or []) + (g.get("aliases") or [])))
                group_vulns = [by_id[i] for i in g.get("ids", []) if i in by_id]
                try:
                    cvss = (
                        float(g.get("max_severity"))
                        if g.get("max_severity") not in (None, "")
                        else None
                    )
                except ValueError:
                    cvss = None
                severity = cvss_to_label(cvss)
                if severity == "UNKNOWN":
                    severity = _db_severity(group_vulns)
                summary = next(
                    (v.get("summary") for v in group_vulns if v.get("summary")), ""
                ) or next(
                    ((v.get("details") or "").strip().split("\n")[0][:200] for v in group_vulns), ""
                )
                findings.append(
                    Finding(
                        repo=repo["full_name"],
                        source=repo["source"],
                        file=rel_file,
                        ecosystem=info.get("ecosystem", ""),
                        package=info.get("name", ""),
                        version=info.get("version", ""),
                        vuln_id=_preferred_id(ids),
                        ids=ids,
                        summary=summary,
                        severity=severity,
                        cvss=cvss,
                        fixed_versions=_fixed_versions(
                            group_vulns, info.get("name", ""), info.get("ecosystem", "")
                        ),
                        details=_details(group_vulns),
                        cwes=_cwes(group_vulns),
                        references=_references(group_vulns),
                        published=min((v.get("published", "") for v in group_vulns), default="")[
                            :10
                        ],
                    )
                )
    return findings, scanned_files, packages


def scan_repos(
    repos: list[dict],
    workspace: Path,
    scanner: str,
    offline: bool = False,
    progress=None,
    cancel=None,
) -> tuple[list[Finding], dict[str, set], dict[str, set], list[str]]:
    repos_root = workspace / "repos"
    db_dir = workspace / "osv-db" if offline else None
    raw_dir = workspace / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    findings: list[Finding] = []
    scanned: dict[str, set] = {}
    packages: dict[str, set] = {}
    warnings: list[str] = []
    for i in range(0, len(repos), BATCH_SIZE):
        batch = repos[i : i + BATCH_SIZE]
        if cancel and cancel():
            raise Cancelled()
        if progress:
            progress(i, len(batch), len(repos))
        data, stderr = run_scanner(scanner, [r["path"] for r in batch], offline, db_dir, cancel)
        (raw_dir / f"osv-batch-{i // BATCH_SIZE + 1:03d}.json").write_text(
            json.dumps(data, ensure_ascii=False), encoding="utf-8"
        )
        warnings += [
            line
            for line in stderr.splitlines()
            if "error" in line.lower() or "failed" in line.lower()
        ]
        f, s, pk = normalize(data, batch, repos_root)
        findings += f
        for k, v in s.items():
            scanned.setdefault(k, set()).update(v)
        for k, v in pk.items():
            packages.setdefault(k, set()).update(v)
    return findings, scanned, packages, warnings
