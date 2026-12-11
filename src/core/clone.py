"""Shallow-clone or update repos. The token never ends up in .git/config or the process list."""

from __future__ import annotations

import base64
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from src.core.sources import Repo

# user name for HTTP basic auth when cloning with a token
_BASIC_USER = {"gitlab": "oauth2", "github": "x-access-token"}


def local_path(workspace: Path, repo: Repo) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._/-]", "_", repo.full_name)
    return workspace / "repos" / repo.source / safe


def _git_env(repo: Repo, token: str) -> dict:
    cred = base64.b64encode(f"{_BASIC_USER[repo.kind]}:{token}".encode()).decode()
    env = dict(os.environ)
    # pass the header via environment instead of -c so it is not visible in `ps` (git >= 2.31)
    env.update(
        {
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.extraHeader",
            "GIT_CONFIG_VALUE_0": f"Authorization: Basic {cred}",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
        }
    )
    return env


def _run(args: list[str], env: dict, cwd: Path | None = None) -> None:
    subprocess.run(
        args,
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=900,
    )


def sync_repo(workspace: Path, repo: Repo, token: str) -> dict:
    dest = local_path(workspace, repo)
    result = {"repo": repo.full_name, "source": repo.source, "path": str(dest)}
    if not repo.default_branch:
        return {**result, "status": "skipped", "detail": "leeres Repo (kein Default-Branch)"}
    env = _git_env(repo, token)
    try:
        if (dest / ".git").is_dir():
            _run(
                ["git", "fetch", "--depth", "1", "--no-tags", "origin", repo.default_branch],
                env,
                dest,
            )
            _run(["git", "reset", "--hard", "--quiet", "FETCH_HEAD"], env, dest)
            _run(["git", "clean", "-fdxq"], env, dest)
            status = "updated"
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            _run(
                [
                    "git",
                    "clone",
                    "--quiet",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--no-tags",
                    "--branch",
                    repo.default_branch,
                    repo.clone_url,
                    str(dest),
                ],
                env,
            )
            status = "cloned"
        return {**result, "status": status}
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or "").strip().replace(token, "***")[-500:]
        return {**result, "status": "error", "detail": detail}
    except subprocess.TimeoutExpired:
        return {**result, "status": "error", "detail": "Timeout beim Klonen"}


def sync_all(
    workspace: Path,
    repos: list[Repo],
    tokens: dict[str, str],
    parallel: int = 8,
    progress=None,
    cancel=None,
) -> list[dict]:
    def job(r: Repo) -> dict:
        if cancel and cancel():
            res = {
                "repo": r.full_name,
                "source": r.source,
                "path": str(local_path(workspace, r)),
                "status": "skipped",
                "detail": "abgebrochen",
            }
        else:
            res = sync_repo(workspace, r, tokens[r.source])
        if progress:
            progress(res)
        return res

    with ThreadPoolExecutor(max_workers=max(1, parallel)) as pool:
        return list(pool.map(job, repos))
