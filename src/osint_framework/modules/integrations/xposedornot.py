"""XposedOrNot — free breach lookup API (no key)."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class XposedOrNotModule(BaseOSINTModule):
    BASE = "https://api.xposedornot.com/v1"

    def __init__(self, config: Any) -> None:
        super().__init__("xposedornot", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=20) as c:
                r = await c.get(f"{self.BASE}/check-email/{target}")
                if r.status_code == 404:
                    return self.format_result({"email": target, "exposed": False})
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"XposedOrNot HTTP {r.status_code}"]
                    )
                data = r.json()
                return self.format_result({
                    "email":    target,
                    "exposed":  True,
                    "breaches": (data.get("breaches") or [[]])[0],
                })
        except Exception as e:
            return self.format_result({}, [f"XposedOrNot request failed: {e}"])
