"""Hudson Rock free-tools API — stealer-log infection lookup."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class HudsonRockModule(BaseOSINTModule):
    BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"

    def __init__(self, config: Any) -> None:
        super().__init__("hudson_rock", config)
        # Hudson Rock free tools don't need a key for basic lookups, but the
        # paid tier does.  Honour the env var if set so authenticated calls
        # work too.
        self.api_key = (
            getattr(config, "hudsonrock_api_key", None)
            or os.getenv("HUDSONROCK_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        headers = {"x-api-key": self.api_key} if self.api_key else {}
        endpoint = "search-by-email" if "@" in target else "search-by-domain"
        param = "email" if "@" in target else "domain"
        try:
            async with httpx.AsyncClient(timeout=30) as c:
                r = await c.get(
                    f"{self.BASE}/{endpoint}",
                    params={param: target},
                    headers=headers,
                )
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"Hudson Rock HTTP {r.status_code}"]
                    )
                return self.format_result(r.json())
        except Exception as e:
            return self.format_result({}, [f"Hudson Rock request failed: {e}"])
