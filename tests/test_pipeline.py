import json
import os
import stat

import pytest
from test_collect import _make_remote
from test_scan import _fixture, _repos

from src.core import config, pipeline, sources


def _cfg(tmp_path, scanner=None):
    cfg = {
        "workspace": str(tmp_path / "ws"),
        "sources": [{"type": "gitlab", "name": "gl", "url": "x"}],
    }
    if scanner:
        cfg["osv_scanner"] = str(scanner)
    return cfg


def test_collect_uses_keyring_token_and_logs(tmp_path, monkeypatch):
    src = _make_remote(tmp_path)
    config.set_token("gl", "from-keyring")
    monkeypatch.setattr(
        sources,
        "list_all",
        lambda cfgs: [sources.Repo("gl", "gitlab", "grp/app", f"file://{src}", "main", "w")],
    )
    lines, steps = [], []
    inv = pipeline.collect(
        _cfg(tmp_path),
        tmp_path / "ws",
        log=lines.append,
        progress=lambda d, t: steps.append((d, t)),
    )
    assert inv["repos"][0]["status"] == "cloned"
    assert steps == [(1, 1)]
    assert any("grp/app" in line for line in lines)


def test_collect_cancel_before_cloning(tmp_path, monkeypatch):
    config.set_token("gl", "t")
    monkeypatch.setattr(sources, "list_all", lambda cfgs: [])
    with pytest.raises(pipeline.Cancelled):
        pipeline.collect(_cfg(tmp_path), tmp_path / "ws", cancel=lambda: True)


@pytest.mark.skipif(os.name == "nt", reason="fake scanner is a shell script")
def test_scan_cancel_kills_running_scanner(tmp_path):
    ws = tmp_path / "ws"
    repos = _repos(ws)
    (ws / "inventory.json").write_text(json.dumps({"repos": repos}))
    fake = tmp_path / "osv-scanner"
    fake.write_text("#!/bin/sh\nexec sleep 30\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    calls = {"n": 0}

    def cancel():
        calls["n"] += 1
        return calls["n"] > 2  # let the scanner start, then cancel

    with pytest.raises(pipeline.Cancelled):
        pipeline.run_scan(_cfg(tmp_path, fake), ws, cancel=cancel)


@pytest.mark.skipif(os.name == "nt", reason="fake scanner is a shell script")
def test_scan_and_report(tmp_path):
    ws = tmp_path / "ws"
    repos = _repos(ws)
    (ws / "inventory.json").write_text(json.dumps({"repos": repos}))
    (tmp_path / "out.json").write_text(json.dumps(_fixture(ws)))
    fake = tmp_path / "osv-scanner"
    fake.write_text(f"#!/bin/sh\ncat {tmp_path}/out.json\nexit 1\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    data = pipeline.run_scan(_cfg(tmp_path, fake), ws)
    assert len(data["findings"]) == 3
    assert pipeline.load_findings(ws)["mode"] == "online"
    html_path, csv_path = pipeline.make_report(ws)
    assert html_path.exists() and csv_path.exists()
