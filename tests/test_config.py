"""Configuration sanity tests."""

from __future__ import annotations

from pathlib import Path

from osint_framework.core.config import Config


def test_defaults_load_cleanly() -> None:
    config = Config()
    assert config.api.cors.enabled is True
    assert config.api.cors.origins == ["*"]
    assert config.api.auth_api_key_header == "X-API-Key"
    assert config.rate_limiting.per_domain == {}


def test_yaml_loads_nested_framework_section(tmp_path: Path) -> None:
    """`framework:` block at the top of the YAML should be hoisted to root."""
    yaml = tmp_path / "test.yaml"
    yaml.write_text(
        """
framework:
  name: "Test Framework"
  max_workers: 7
  timeout: 99
rate_limiting:
  default_rate: 2.0
  per_domain:
    "api.example.com": 0.5
""".strip()
    )

    config = Config.from_yaml(yaml)
    assert config.name == "Test Framework"
    assert config.max_workers == 7
    assert config.timeout == 99
    assert config.rate_limiting.default_rate == 2.0
    assert config.rate_limiting.per_domain["api.example.com"] == 0.5
