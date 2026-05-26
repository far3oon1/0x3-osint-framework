"""Smoke tests for domain modules — verify they instantiate and respond on bad input."""

from __future__ import annotations

import pytest

from osint_framework.core.config import Config
from osint_framework.modules.domain.dns import DNSModule
from osint_framework.modules.domain.geolocate import GeolocateModule
from osint_framework.modules.domain.ssl import SSLModule
from osint_framework.modules.domain.subdomains import SubdomainModule
from osint_framework.modules.domain.whois import WhoisModule


@pytest.fixture
def config() -> Config:
    return Config()


def test_modules_instantiate(config: Config) -> None:
    """Every domain module class can be constructed without raising."""
    assert WhoisModule(config).name == "domain_whois"
    assert DNSModule(config).name == "domain_dns"
    assert SubdomainModule(config).name == "domain_subdomains"
    assert SSLModule(config).name == "domain_ssl"
    assert GeolocateModule(config).name == "domain_geolocate"


@pytest.mark.asyncio
async def test_whois_empty_target_returns_error(config: Config) -> None:
    """An empty target should yield a structured error, not raise."""
    result = await WhoisModule(config).run("")
    assert result["success"] is False
    assert any("Invalid" in e for e in result["errors"])
