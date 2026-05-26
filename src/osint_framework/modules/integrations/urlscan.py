"""urlscan.io integration — submit and search URL scans."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class UrlscanModule(BaseOSINTModule):
    """Look up a domain or URL on urlscan.io."""

    def __init__(self, config: Any) -> None:
        super().__init__("urlscan", config)
        self.api_key = (
            getattr(config, "urlscan_api_key", None) or os.getenv("URLSCAN_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["URLSCAN_API_KEY not set"])
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    "https://urlscan.io/api/v1/search/",
                    params={"q": f"domain:{target}", "size": 20},
                    headers={"API-Key": self.api_key},
                    timeout=30,
                )
                if resp.status_code != 200:
                    return self.format_result(
                        {}, [f"urlscan.io HTTP {resp.status_code}"]
                    )
                data = resp.json()
                return self.format_result({
                    "total": data.get("total"),
                    "results": [
                        {
                            "uuid": r.get("_id"),
                            "url": (r.get("page") or {}).get("url"),
                            "task_time": (r.get("task") or {}).get("time"),
                            "screenshot": (r.get("screenshot")),
                            "report":
                                f"https://urlscan.io/result/{r.get('_id')}/",
                        }
                        for r in (data.get("results") or [])[:20]
                    ],
                })
        except Exception as e:
            return self.format_result({}, [f"urlscan.io request failed: {e}"])
