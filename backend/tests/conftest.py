import pytest

from app import config


@pytest.fixture
def stubs(monkeypatch):
    """Run every agent on canned data (no network, no subprocesses)."""
    monkeypatch.setattr(config, "STUBS", {k: True for k in config.STUBS})


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setattr("app.tools.cache.CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr("app.tools.cache.OFFLINE", False)
    monkeypatch.setattr(config, "OFFLINE", False)
    monkeypatch.setattr(config, "FORCE_BAD_VERSION", "")
    monkeypatch.setattr("app.tools.llm.get_llm", lambda: None)  # tests never call a real model
