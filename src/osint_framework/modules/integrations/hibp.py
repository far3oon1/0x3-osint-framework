"""HaveIBeenPwned v3 API integration — authenticated breach + paste lookup."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class HibpModule(BaseOSINTModule):
    BASE = "https://haveibeenpwned.com/api/v3"

    def __init__(self, config: Any) -> None:
        super().__init__("hibp", config)
        self.api_key = (
            getattr(config, "hibp_api_key", None) or os.getenv("HIBP_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["HIBP_API_KEY not set"])
        headers = {
            "hibp-api-key": self.api_key,
            "user-agent": "0x3-osint-framework",
        }
        out: dict[str, Any] = {"breaches": [], "pastes": []}
        try:
            async with httpx.AsyncClient(timeout=30, headers=headers) as c:
                r = await c.get(f"{self.BASE}/breachedaccount/{target}",
                                params={"truncateResponse": "false"})
                if r.status_code == 200:
                    out["breaches"] = r.json()
                elif r.status_code != 404:
                    return self.format_result(
                        out, [f"breaches HTTP {r.status_code}"]
                    )
                r = await c.get(f"{self.BASE}/pasteaccount/{target}")
                if r.status_code == 200:
                    out["pastes"] = r.json()
                elif r.status_code != 404:
                    out.setdefault("warnings", []).append(
                        f"pastes HTTP {r.status_code}"
                    )
            return self.format_result(out)
        except Exception as e:
            return self.format_result({}, [f"HIBP request failed: {e}"])
