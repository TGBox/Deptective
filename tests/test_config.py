import tomllib

import pytest

from src.core import config


def test_dumps_roundtrip(tmp_path):
    cfg = {
        "workspace": "C:\\Daten\\ws",
        "parallel": 4,
        "offline": True,
        "sources": [
            {"type": "github", "name": "gh", "orgs": ["a", "b"], "include_forks": False},
            {"type": "gitlab", "name": "gl", "url": "https://gl.example", "groups": []},
        ],
    }
    path = tmp_path / "d.toml"
    config.save_config(cfg, path)
    assert config.load_config(path) == cfg
    assert "token" not in path.read_text().lower().replace("tokens are not stored", "")
    assert tomllib.loads(path.read_text())["workspace"] == "C:\\Daten\\ws"


def test_validate_rejects_bad_sources():
    with pytest.raises(ValueError, match="keine Quellen"):
        config.validate({"sources": []})
    with pytest.raises(ValueError, match="unbekannten Typ"):
        config.validate({"sources": [{"type": "svn", "name": "x"}]})
    with pytest.raises(ValueError, match="url"):
        config.validate({"sources": [{"type": "gitlab", "name": "x"}]})
    with pytest.raises(ValueError, match="eindeutig"):
        config.validate({"sources": [{"type": "github", "name": "x"}] * 2})


def test_token_env_wins_over_keyring(monkeypatch, fake_keyring):
    config.set_token("gh", "from-keyring")
    src = {"name": "gh", "token_env": "GH_TOK"}
    monkeypatch.delenv("GH_TOK", raising=False)
    assert config.get_token(src) == "from-keyring"
    monkeypatch.setenv("GH_TOK", "from-env")
    assert config.get_token(src) == "from-env"


def test_set_and_delete_token(fake_keyring):
    config.set_token("gl", "secret")
    assert fake_keyring.store[(config.KEYRING_SERVICE, "gl")] == "secret"
    config.set_token("gl", None)
    assert config.get_token({"name": "gl"}) is None
    config.set_token("gl", None)  # deleting twice is fine


def test_require_token_message():
    with pytest.raises(ValueError, match="kein Token"):
        config.require_token({"name": "gh"})
