import json
import subprocess
from pathlib import Path

import pytest

from src.cli import main
from src.core import clone, sources


def test_gitlab_pagination(monkeypatch):
    monkeypatch.setenv("GL", "tok")
    pages = {
        "1": (
            [
                {
                    "id": 1,
                    "path_with_namespace": "g/b",
                    "http_url_to_repo": "u1",
                    "default_branch": "main",
                    "web_url": "w1",
                }
            ],
            {"x-next-page": "2"},
        ),
        "2": (
            [
                {
                    "id": 2,
                    "path_with_namespace": "g/a",
                    "http_url_to_repo": "u2",
                    "default_branch": None,
                    "web_url": "w2",
                }
            ],
            {"x-next-page": ""},
        ),
    }
    calls = []

    def fake_get(url, headers):
        calls.append(url)
        assert headers["PRIVATE-TOKEN"] == "tok"
        return pages[url.split("page=")[-1]]

    monkeypatch.setattr(sources, "_get", fake_get)
    repos = sources.list_gitlab(
        {"name": "gl", "url": "https://gl.example/", "token_env": "GL", "groups": ["g"]}
    )
    assert [r.full_name for r in repos] == ["g/a", "g/b"]
    assert "groups/g/projects" in calls[0] and "include_subgroups=true" in calls[0]
    assert "archived=false" in calls[0]


def test_github_pagination_and_filters(monkeypatch):
    monkeypatch.setenv("GH", "tok")
    base = {"clone_url": "c", "html_url": "h", "default_branch": "main"}
    responses = {
        "https://api.github.com/orgs/o/repos?type=all&per_page=100": (
            [
                {"id": 1, "full_name": "o/keep", **base},
                {"id": 2, "full_name": "o/fork", "fork": True, **base},
            ],
            {"link": '<https://api.github.com/next>; rel="next", <x>; rel="last"'},
        ),
        "https://api.github.com/next": (
            [{"id": 3, "full_name": "o/old", "archived": True, **base}],
            {},
        ),
    }
    monkeypatch.setattr(sources, "_get", lambda url, h: responses[url])
    repos = sources.list_github({"name": "gh", "token_env": "GH", "orgs": ["o"]})
    assert [r.full_name for r in repos] == ["o/keep"]


def test_missing_token_env(monkeypatch):
    monkeypatch.delenv("NOPE", raising=False)
    with pytest.raises(ValueError, match="NOPE"):
        sources.list_github({"name": "gh", "token_env": "NOPE"})


def _make_remote(tmp: Path) -> Path:
    src = tmp / "src"
    src.mkdir()
    g = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t"]
    subprocess.run(["git", "init", "-q", "-b", "main", str(src)], check=True)
    (src / "requirements.txt").write_text("requests==2.19.0\n")
    subprocess.run(g + ["add", "."], check=True)
    subprocess.run(g + ["commit", "-qm", "init"], check=True)
    return src


def test_clone_then_update(tmp_path):
    src = _make_remote(tmp_path)
    repo = sources.Repo("gl", "gitlab", "grp/app", f"file://{src}", "main", "w")
    ws = tmp_path / "ws"
    r1 = clone.sync_repo(ws, repo, "secret")
    assert r1["status"] == "cloned", r1
    assert (Path(r1["path"]) / "requirements.txt").exists()
    assert "secret" not in (Path(r1["path"]) / ".git" / "config").read_text()
    r2 = clone.sync_repo(ws, repo, "secret")
    assert r2["status"] == "updated", r2


def test_empty_repo_skipped(tmp_path):
    repo = sources.Repo("gl", "gitlab", "grp/empty", "file:///nope", None, "w")
    assert clone.sync_repo(tmp_path, repo, "t")["status"] == "skipped"


def test_clone_error_hides_token(tmp_path):
    repo = sources.Repo("gl", "gitlab", "grp/x", "file:///does/not/exist/secret", "main", "w")
    res = clone.sync_repo(tmp_path, repo, "secret")
    assert res["status"] == "error" and "secret" not in res["detail"]


def test_cli_collect_end_to_end(tmp_path, monkeypatch):
    src = _make_remote(tmp_path)
    monkeypatch.setenv("GL", "tok")
    monkeypatch.setattr(
        sources,
        "list_all",
        lambda cfgs: [sources.Repo("gl", "gitlab", "grp/app", f"file://{src}", "main", "w")],
    )
    cfg = tmp_path / "d.toml"
    cfg.write_text('[[sources]]\ntype="gitlab"\nname="gl"\nurl="x"\ntoken_env="GL"\n')
    assert main(["collect", "-c", str(cfg), "-w", str(tmp_path / "ws")]) == 0
    inv = json.loads((tmp_path / "ws" / "inventory.json").read_text())
    assert inv["repos"][0]["status"] == "cloned"


def test_missing_config_gives_friendly_error(tmp_path, capsys):
    assert main(["run", "-c", str(tmp_path / "missing.toml")]) == 2
    err = capsys.readouterr().err
    assert "nicht gefunden" in err and "deptective.example.toml" in err


def test_invalid_toml_gives_friendly_error(tmp_path, capsys):
    cfg = tmp_path / "bad.toml"
    cfg.write_text("[[sources]\n")
    assert main(["collect", "-c", str(cfg)]) == 2
    assert "kein gültiges TOML" in capsys.readouterr().err


def test_github_unknown_org_hints_at_user_account(monkeypatch):
    import urllib.error

    monkeypatch.setenv("GH", "tok")

    def fake_get(url, headers):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(sources, "_get", fake_get)
    with pytest.raises(ValueError, match="Benutzerkonto"):
        sources.list_github({"name": "gh", "token_env": "GH", "orgs": ["someuser"]})


def test_unreachable_server_names_source_and_host(monkeypatch):
    import urllib.error

    monkeypatch.setenv("GL", "tok")

    def fake_get(url, headers):
        raise urllib.error.URLError("[Errno 11001] getaddrinfo failed")

    monkeypatch.setattr(sources, "_get", fake_get)
    cfg = {
        "type": "gitlab",
        "name": "gitlab-intern",
        "url": "https://gitlab.example.de",
        "token_env": "GL",
    }
    with pytest.raises(ValueError, match="gitlab-intern.*gitlab.example.de"):
        sources.list_all([cfg])
