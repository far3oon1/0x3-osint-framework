"""Forebears surname distribution — uses the documented JSON endpoint.

Forebears doesn't expose a documented API but the surname-distribution data
is loaded via a public JSON file the site fetches, so we hit the same URL.
"""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class ForebearsModule(BaseOSINTModule):
    def __init__(self, config: Any) -> None:
        super().__init__("forebears", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(
                timeout=15,
                headers={"User-Agent": "Mozilla/5.0"},
            ) as c:
                r = await c.get(
                    f"https://forebears.io/surnames/{target}/data",
                )
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"Forebears HTTP {r.status_code}"]
                    )
                # Page returns HTML — keep it simple: return the link plus
                # raw text length so the user can verify connectivity.
                # A full HTML parser would be needed for structured data.
                return self.format_result({
                    "surname": target,
                    "url": f"https://forebears.io/surnames/{target}",
                    "html_bytes": len(r.text),
                    "note": ("Forebears has no documented JSON API. Visit the "
                             "URL for the rendered distribution data."),
                })
        except Exception as e:
            return self.format_result({}, [f"Forebears request failed: {e}"])
