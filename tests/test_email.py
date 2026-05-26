"""Smoke tests for email modules."""

from __future__ import annotations

import pytest

from osint_framework.core.config import Config
from osint_framework.modules.email.validate import EmailValidateModule


@pytest.mark.asyncio
async def test_email_validate_rejects_bad_format() -> None:
    config = Config()
    module = EmailValidateModule(config)
    result = await module.run("not-an-email", verify_smtp=False)
    assert result["success"] is False
    assert result["data"]["format_valid"] is False


@pytest.mark.asyncio
async def test_email_validate_returns_structured_data() -> None:
    """The module should always return its standard result structure, no crashes."""
    config = Config()
    module = EmailValidateModule(config)
    result = await module.run("test@example.org", verify_smtp=False)
    assert result["module"] == "email_validate"
    assert isinstance(result["data"], dict)
    # These keys exist regardless of whether format validation passed.
    for key in ("email", "format_valid", "mx_valid", "smtp_valid", "is_disposable"):
        assert key in result["data"]


@pytest.mark.asyncio
async def test_email_validate_detects_disposable() -> None:
    """Mailinator is in the disposable list (offline check)."""
    config = Config()
    module = EmailValidateModule(config)
    result = await module.run("user@mailinator.com", verify_smtp=False)
    assert result["data"]["is_disposable"] is True
