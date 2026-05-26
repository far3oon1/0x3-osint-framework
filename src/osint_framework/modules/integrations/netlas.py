"""Netlas integration — attack-surface and infrastructure search."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class NetlasModule(BaseOSINTModule):
    BASE = "https://app.netlas.io/api"

    def __init__(self, config: Any) -> None:
        super().__init__("netlas", config)
        self.api_key = (
            getattr(config, "netlas_api_key", None) or os.getenv("NETLAS_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["NETLAS_API_KEY not set"])
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.BASE}/responses/",
                    params={"q": f"host:{target}", "size": 20},
                    headers={"X-API-Key": self.api_key},
                    timeout=30,
                )
                if resp.status_code != 200:
                    return self.format_result(
                        {}, [f"Netlas HTTP {resp.status_code}"]
                    )
                return self.format_result(resp.json())
        except Exception as e:
            return self.format_result({}, [f"Netlas request failed: {e}"])
