import json
import os
import stat
from pathlib import Path

import pytest

from src.cli import main
from src.core import scan

FIXTURE = Path(__file__).parent / "fixtures" / "osv_sample.json"


def _repos(ws: Path) -> list[dict]:
    names = [("gl", "grp/app"), ("gh", "org/web"), ("gh", "org/clean"), ("gl", "grp/cpp-legacy")]
    out = []
    for src, name in names:
        p = ws / "repos" / src / name
        p.mkdir(parents=True, exist_ok=True)
        out.append(
            {
                "source": src,
                "full_name": name,
                "path": str(p),
                "status": "cloned",
                "web_url": f"https://x/{name}",
                "default_branch": "main",
            }
        )
    return out


def _fixture(ws: Path) -> dict:
    return json.loads(FIXTURE.read_text().replace("__WS__", ws.as_posix()))


def test_normalize(tmp_path):
    repos = _repos(tmp_path)
    findings, scanned, packages = scan.normalize(_fixture(tmp_path), repos, tmp_path / "repos")
    by_id = {f.vuln_id: f for f in findings}
    assert set(by_id) == {"CVE-2018-18074", "CVE-2023-32681", "CVE-2021-23337"}

    f = by_id["CVE-2018-18074"]
    assert (f.repo, f.source, f.file, f.package, f.version) == (
        "grp/app",
        "gl",
        "requirements.txt",
        "requests",
        "2.19.0",
    )
    assert f.severity == "HIGH" and f.cvss == 7.5 and f.fixed_versions == ["2.20.0"]
    assert "GHSA-x84v-xcm2-53pg" in f.ids

    # no CVSS score -> severity from the database (MODERATE -> MEDIUM)
    assert by_id["CVE-2023-32681"].severity == "MEDIUM" and by_id["CVE-2023-32681"].cvss is None
    assert by_id["CVE-2021-23337"].severity == "CRITICAL"
    assert by_id["CVE-2021-23337"].file == "frontend/package-lock.json"

    assert scanned["gh:org/clean"] == {"go.mod"}
    assert "gl:grp/cpp-legacy" not in scanned
    # packages without vulnerabilities are counted but produce no findings
    assert packages["gh:org/clean"] == {("Go", "golang.org/x/text", "0.14.0")}
    assert len(packages["gl:grp/app"]) == 1


def test_match_repo_prefers_longest_and_windows_paths():
    keys = {"repos/gl/a/b/": {"n": "short"}, "repos/gl/a/b/c/": {"n": "long"}}
    repo, rel = scan.match_repo(r"C:\ws\repos\gl\a\b\c\pom.xml", keys)
    assert repo["n"] == "long" and rel == "pom.xml"
    assert scan.match_repo("/ws/repos/gl/x/a/b/pom.xml", keys) is None


@pytest.mark.parametrize(
    "score,label",
    [(9.8, "CRITICAL"), (7.0, "HIGH"), (5.3, "MEDIUM"), (0.1, "LOW"), (None, "UNKNOWN")],
)
def test_cvss_labels(score, label):
    assert scan.cvss_to_label(score) == label


def test_build_command_online_vs_offline():
    online = scan.build_command("osv", ["a"], offline=False)
    offline = scan.build_command("osv", ["a"], offline=True)
    assert "--offline-vulnerabilities" not in online
    assert "--offline-vulnerabilities" in offline and "--download-offline-databases" in offline
    assert online[-2:] == ["--", "a"]
    assert "--all-packages" in online and "--all-packages" in offline
    assert "--no-ignore" in online and "--no-ignore" in offline


def test_scanner_not_found(monkeypatch):
    monkeypatch.setattr(scan.shutil, "which", lambda _: None)
    with pytest.raises(scan.ScannerNotFound):
        scan.find_scanner(None)


@pytest.mark.skipif(os.name == "nt", reason="fake scanner is a shell script")
@pytest.mark.parametrize("offline", [False, True])
def test_cli_scan_end_to_end(tmp_path, monkeypatch, offline):
    ws = tmp_path / "ws"
    repos = _repos(ws)
    (ws / "inventory.json").write_text(json.dumps({"repos": repos}))
    (tmp_path / "out.json").write_text(json.dumps(_fixture(ws)))
    fake = tmp_path / "osv-scanner"
    fake.write_text(
        f'#!/bin/sh\necho "$@" > {tmp_path}/args.txt\n'
        f'echo "$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY" > {tmp_path}/env.txt\n'
        f"cat {tmp_path}/out.json\nexit 1\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    cfg = tmp_path / "d.toml"
    cfg.write_text(
        f'osv_scanner = "{fake}"\n[[sources]]\ntype="gitlab"\nname="gl"\nurl="x"\ntoken_env="T"\n'
    )

    argv = ["scan", "-c", str(cfg), "-w", str(ws)] + (["--offline"] if offline else [])
    assert main(argv) == 0

    args = (tmp_path / "args.txt").read_text()
    assert ("--offline-vulnerabilities" in args) == offline
    if offline:
        assert (tmp_path / "env.txt").read_text().strip() == str(ws / "osv-db")

    out = json.loads((ws / "findings.json").read_text())
    assert out["mode"] == ("offline" if offline else "online")
    assert len(out["findings"]) == 3
    rows = {r["repo"]: r for r in out["repos"]}
    assert rows["grp/app"]["by_severity"]["HIGH"] == 1
    assert rows["org/clean"]["checked"] and rows["org/clean"]["findings"] == 0
    assert rows["org/clean"]["packages"] == 1
    assert not rows["grp/cpp-legacy"]["checked"]


def test_cli_scan_without_inventory(tmp_path):
    cfg = tmp_path / "d.toml"
    cfg.write_text('[[sources]]\ntype="gitlab"\nname="gl"\nurl="x"\ntoken_env="T"\n')
    assert main(["scan", "-c", str(cfg), "-w", str(tmp_path)]) == 2


@pytest.mark.skipif(os.name == "nt", reason="fake scanner is a shell script")
def test_failed_vuln_matching_is_an_error_not_all_clear(tmp_path):
    fake = tmp_path / "osv-scanner"
    fake.write_text(
        "#!/bin/sh\necho '{\"results\": []}'\n"
        "echo 'Error during extraction: (extracting as vulnmatch/osvdev) max retries exceeded' >&2\n"
        "exit 127\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    with pytest.raises(RuntimeError, match="unvollständig"):
        scan.run_scanner(str(fake), [str(tmp_path)], offline=False, db_dir=None)
