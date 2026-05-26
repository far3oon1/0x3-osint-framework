"""IPinfo integration — geolocation / ASN / abuse contacts for an IP or domain."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class IpinfoModule(BaseOSINTModule):
    def __init__(self, config: Any) -> None:
        super().__init__("ipinfo", config)
        self.token = (
            getattr(config, "ipinfo_token", None) or os.getenv("IPINFO_TOKEN")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.token:
            return self.format_result({}, ["IPINFO_TOKEN not set"])
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"https://ipinfo.io/{target}/json",
                    params={"token": self.token},
                    timeout=15,
                )
                if resp.status_code != 200:
                    return self.format_result(
                        {}, [f"ipinfo HTTP {resp.status_code}"]
                    )
                return self.format_result(resp.json())
        except Exception as e:
            return self.format_result({}, [f"ipinfo request failed: {e}"])
