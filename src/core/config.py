"""Load, validate and save deptective.toml, and resolve access tokens."""

from __future__ import annotations

import contextlib
import os
import tomllib
from pathlib import Path
from typing import Any

KEYRING_SERVICE = "Deptective"
SOURCE_TYPES = ("gitlab", "github")

DEFAULTS: dict[str, Any] = {"workspace": "./workspace", "parallel": 8, "offline": False}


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
    validate(cfg, str(path))
    return cfg


def validate(cfg: dict, origin: str = "Konfiguration") -> None:
    if not cfg.get("sources"):
        raise ValueError(f"{origin}: keine Quellen ([[sources]]) konfiguriert")
    for i, s in enumerate(cfg["sources"]):
        s.setdefault("name", f"{s.get('type', 'quelle')}-{i}")
        if s.get("type") not in SOURCE_TYPES:
            raise ValueError(
                f"{origin}: Quelle {s['name']!r} hat unbekannten Typ {s.get('type')!r}"
            )
        if s["type"] == "gitlab" and not s.get("url"):
            raise ValueError(f"{origin}: GitLab-Quelle {s['name']!r} braucht eine url")
    names = [s["name"] for s in cfg["sources"]]
    if len(names) != len(set(names)):
        raise ValueError(f"{origin}: Quellen-Namen (name) müssen eindeutig sein")


# ---------------------------------------------------------------- writing


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int | float):
        return str(v)
    if isinstance(v, list | tuple):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    s = str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{s}"'


def dumps(cfg: dict) -> str:
    """Serialize the (flat) config schema to TOML. Tokens are never part of it."""
    lines = ["# Deptective configuration. Tokens are not stored here.", ""]
    for key, value in cfg.items():
        if key != "sources" and value is not None and value != "":
            lines.append(f"{key} = {_toml_value(value)}")
    for src in cfg.get("sources", []):
        lines += ["", "[[sources]]"]
        for key, value in src.items():
            if value is not None and value != "":
                lines.append(f"{key} = {_toml_value(value)}")
    return "\n".join(lines) + "\n"


def save_config(cfg: dict, path: Path) -> None:
    validate(cfg, str(path))
    path.write_text(dumps(cfg), encoding="utf-8")


# ---------------------------------------------------------------- tokens


def _keyring():
    try:
        import keyring

        return keyring
    except ImportError:  # pragma: no cover - keyring is a regular dependency
        return None


def get_token(source: dict) -> str | None:
    """Environment variable (if configured and set) wins, then the OS credential store."""
    env = source.get("token_env")
    if env and os.environ.get(env):
        return os.environ[env]
    kr = _keyring()
    if kr is None:
        return None
    try:
        return kr.get_password(KEYRING_SERVICE, source["name"])
    except Exception:  # noqa: BLE001 - a broken backend must not crash the app
        return None


def set_token(source_name: str, token: str | None) -> None:
    kr = _keyring()
    if kr is None:
        raise ValueError(
            "Das Paket keyring ist nicht installiert, Tokens können nicht gespeichert werden."
        )
    if token:
        kr.set_password(KEYRING_SERVICE, source_name, token)
    else:
        # nothing stored is fine
        with contextlib.suppress(Exception):
            kr.delete_password(KEYRING_SERVICE, source_name)


def require_token(source: dict) -> str:
    tok = get_token(source)
    if not tok:
        env = source.get("token_env")
        where = f"Umgebungsvariable {env} oder " if env else ""
        raise ValueError(
            f"Quelle {source.get('name')!r}: kein Token gefunden ({where}Windows-Anmeldeinformationen). "
            "Token in den Einstellungen der GUI hinterlegen."
        )
    return tok
