"""Fetch repository lists from GitLab and GitHub via their REST APIs (stdlib only)."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass


@dataclass
class Repo:
    source: str  # source name from the config
    kind: str  # "gitlab" | "github"
    full_name: str  # e.g. "group/subgroup/project" or "org/repo"
    clone_url: str  # HTTPS clone URL (without token)
    default_branch: str | None
    web_url: str
    archived: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _get(url: str, headers: dict) -> tuple[object, dict]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp), {k.lower(): v for k, v in resp.headers.items()}


def _token(cfg: dict) -> str:
    env = cfg.get("token_env")
    if not env:
        raise ValueError(f"Quelle {cfg.get('name')!r}: token_env fehlt")
    tok = os.environ.get(env)
    if not tok:
        raise ValueError(f"Quelle {cfg.get('name')!r}: Umgebungsvariable {env} ist nicht gesetzt")
    return tok


# ---------------------------------------------------------------- GitLab


def list_gitlab(cfg: dict) -> list[Repo]:
    base = cfg["url"].rstrip("/") + "/api/v4"
    headers = {"PRIVATE-TOKEN": _token(cfg)}
    params = {"per_page": "100", "simple": "true", "order_by": "id", "sort": "asc"}
    if not cfg.get("include_archived", False):
        params["archived"] = "false"

    groups = cfg.get("groups") or []
    if groups:
        endpoints = [
            (
                f"{base}/groups/{urllib.parse.quote(g, safe='')}/projects",
                {**params, "include_subgroups": "true"},
            )
            for g in groups
        ]
    else:
        endpoints = [(f"{base}/projects", {**params, "membership": "true"})]

    seen: dict[int, Repo] = {}
    for url, p in endpoints:
        page = "1"
        while page:
            data, hdrs = _get(f"{url}?{urllib.parse.urlencode({**p, 'page': page})}", headers)
            for proj in data:
                seen[proj["id"]] = Repo(
                    source=cfg.get("name", "gitlab"),
                    kind="gitlab",
                    full_name=proj["path_with_namespace"],
                    clone_url=proj["http_url_to_repo"],
                    default_branch=proj.get("default_branch"),
                    web_url=proj["web_url"],
                    archived=bool(proj.get("archived", False)),
                )
            page = hdrs.get("x-next-page", "")
    return sorted(seen.values(), key=lambda r: r.full_name.lower())


# ---------------------------------------------------------------- GitHub

_LINK_NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


def list_github(cfg: dict) -> list[Repo]:
    api = cfg.get("api_url", "https://api.github.com").rstrip("/")
    headers = {
        "Authorization": f"Bearer {_token(cfg)}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    orgs = cfg.get("orgs") or []
    if orgs:
        urls = [f"{api}/orgs/{urllib.parse.quote(o)}/repos?type=all&per_page=100" for o in orgs]
    else:
        urls = [f"{api}/user/repos?affiliation=owner,collaborator,organization_member&per_page=100"]

    seen: dict[int, Repo] = {}
    for url in urls:
        next_url: str | None = url
        while next_url:
            try:
                data, hdrs = _get(next_url, headers)
            except urllib.error.HTTPError as e:
                if e.code == 404 and "/orgs/" in next_url:
                    org = urllib.parse.unquote(next_url.split("/orgs/")[1].split("/")[0])
                    raise ValueError(
                        f"GitHub-Organisation {org!r} nicht gefunden oder kein Zugriff. "
                        "Ist es ein Benutzerkonto, lass `orgs` leer (dann werden alle Repos "
                        "geprüft, auf die das Token Zugriff hat)."
                    ) from e
                raise
            for r in data:
                if r.get("archived") and not cfg.get("include_archived", False):
                    continue
                if r.get("fork") and not cfg.get("include_forks", False):
                    continue
                seen[r["id"]] = Repo(
                    source=cfg.get("name", "github"),
                    kind="github",
                    full_name=r["full_name"],
                    clone_url=r["clone_url"],
                    default_branch=r.get("default_branch"),
                    web_url=r["html_url"],
                    archived=bool(r.get("archived", False)),
                )
            m = _LINK_NEXT.search(hdrs.get("link", ""))
            next_url = m.group(1) if m else None
    return sorted(seen.values(), key=lambda r: r.full_name.lower())


LISTERS = {"gitlab": list_gitlab, "github": list_github}


def list_all(sources: list[dict]) -> list[Repo]:
    repos: list[Repo] = []
    for cfg in sources:
        kind = cfg.get("type")
        if kind not in LISTERS:
            raise ValueError(f"Unbekannter Quellentyp {kind!r} (erlaubt: gitlab, github)")
        try:
            repos.extend(LISTERS[kind](cfg))
        except urllib.error.HTTPError:
            raise
        except urllib.error.URLError as e:
            host = cfg.get("url") or cfg.get("api_url") or "https://api.github.com"
            raise ValueError(
                f"Quelle {cfg.get('name')!r}: Server {host} nicht erreichbar ({e.reason}). "
                "Adresse in deptective.toml prüfen oder den Block entfernen."
            ) from e
    return repos
