"""Smoke tests for the username search module."""

from __future__ import annotations

from osint_framework.core.config import Config
from osint_framework.modules.username.search import UsernameSearchModule


def test_username_module_has_platforms() -> None:
    """The platforms catalog should be populated with at least 50 entries."""
    module = UsernameSearchModule(Config())
    assert module.name == "username_search"
    assert len(module.PLATFORMS) >= 50
    # Spot-check that classic platforms are present.
    for key in ("github", "reddit", "gitlab", "hackernews", "keybase"):
        assert key in module.PLATFORMS
