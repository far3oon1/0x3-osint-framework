"""General helper utilities."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any


def hash_string(data: str, algorithm: str = "sha256") -> str:
    """Hash a string using specified algorithm."""
    hasher = hashlib.new(algorithm)
    hasher.update(data.encode())
    return hasher.hexdigest()


def extract_emails(text: str) -> list[str]:
    """Extract email addresses from text."""
    pattern = r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
    return list(set(re.findall(pattern, text)))


def extract_ips(text: str) -> list[str]:
    """Extract IP addresses from text."""
    pattern = r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
    return list(set(re.findall(pattern, text)))


def extract_domains(text: str) -> list[str]:
    """Extract domain names from text."""
    pattern = r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]"
    return list(set(re.findall(pattern, text)))


def extract_crypto_addresses(text: str) -> dict[str, list[str]]:
    """Extract cryptocurrency addresses from text."""
    patterns = {
        "bitcoin": r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\bbc1[a-z0-9]{39,59}\b",
        "ethereum": r"\b0x[a-fA-F0-9]{40}\b",
        "monero": r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b",
    }
    return {k: list(set(re.findall(v, text))) for k, v in patterns.items()}


def extract_pgp_keys(text: str) -> list[str]:
    """Extract PGP public keys from text."""
    pattern = r"-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----"
    return re.findall(pattern, text)


def timestamp() -> str:
    """Return current UTC timestamp string."""
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")


def sanitize_filename(name: str) -> str:
    """Sanitize a string for use as filename."""
    return re.sub(r"[^a-zA-Z0-9_-]", "_", name)
