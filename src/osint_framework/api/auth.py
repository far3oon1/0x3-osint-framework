"""API authentication and authorization."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import HTTPException, Header

from ..core.config import Config


class APIKeyAuth:
    """API key authentication handler."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.enabled = config.api.auth_enabled
        self.header = config.api.auth_api_key_header
        # In production, load from secure storage
        self._keys = {"demo-key-12345": "demo"}

    async def __call__(self, api_key: str = Header(None, alias="X-API-Key")) -> str:
        if not self.enabled:
            return "anonymous"

        if not api_key:
            raise HTTPException(status_code=401, detail="API key required")

        if api_key not in self._keys:
            raise HTTPException(status_code=403, detail="Invalid API key")

        return self._keys[api_key]
