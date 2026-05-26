"""Input validation utilities for OSINT targets."""

from __future__ import annotations

import re
from typing import Any

import dns.resolver
import tldextract
from email_validator import EmailNotValidError, validate_email


class TargetValidator:
    """Validates various OSINT target types."""

    DOMAIN_PATTERN = re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$"
    )
    IP_PATTERN = re.compile(
        r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    )
    USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
    PHONE_PATTERN = re.compile(r"^\+?[1-9]\d{1,14}$")

    @classmethod
    def is_domain(cls, target: str) -> bool:
        extracted = tldextract.extract(target)
        return bool(extracted.domain and extracted.suffix)

    @classmethod
    def is_ip(cls, target: str) -> bool:
        return bool(cls.IP_PATTERN.match(target))

    @classmethod
    def is_email(cls, target: str) -> bool:
        try:
            validate_email(target)
            return True
        except EmailNotValidError:
            return False

    @classmethod
    def is_username(cls, target: str) -> bool:
        return bool(cls.USERNAME_PATTERN.match(target))

    @classmethod
    def is_phone(cls, target: str) -> bool:
        return bool(cls.PHONE_PATTERN.match(target.replace(" ", "")))

    @classmethod
    def classify(cls, target: str) -> str:
        if cls.is_email(target):
            return "email"
        if cls.is_ip(target):
            return "ip"
        if cls.is_domain(target):
            return "domain"
        if cls.is_username(target):
            return "username"
        if cls.is_phone(target):
            return "phone"
        return "unknown"
