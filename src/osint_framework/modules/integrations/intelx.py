"""Intelligence X integration — search public leak / darknet / document index."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class IntelxModule(BaseOSINTModule):
    BASE = "https://2.intelx.io"

    def __init__(self, config: Any) -> None:
        super().__init__("intelx", config)
        self.api_key = (
            getattr(config, "intelx_api_key", None) or os.getenv("INTELX_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["INTELX_API_KEY not set"])
        headers = {"x-key": self.api_key}
        try:
            async with httpx.AsyncClient(timeout=30, headers=headers) as c:
                # IntelX uses a two-step async API: POST term, then GET results.
                start = await c.post(
                    f"{self.BASE}/intelligent/search",
                    json={
                        "term": target,
                        "maxresults": 50,
                        "media": 0,
                        "sort": 2,
                        "terminate": [],
                    },
                )
                if start.status_code != 200:
                    return self.format_result(
                        {}, [f"IntelX start HTTP {start.status_code}"]
                    )
                search_id = start.json().get("id")
                if not search_id:
                    return self.format_result(
                        {}, ["IntelX did not return a search id"]
                    )
                result = await c.get(
                    f"{self.BASE}/intelligent/search/result",
                    params={"id": search_id, "limit": 50},
                )
                if result.status_code != 200:
                    return self.format_result(
                        {}, [f"IntelX result HTTP {result.status_code}"]
                    )
                data = result.json()
                return self.format_result({
                    "search_id": search_id,
                    "status": data.get("status"),
                    "records": [
                        {
                            "name":   r.get("name"),
                            "type":   r.get("type"),
                            "added":  r.get("added"),
                            "bucket": r.get("bucket"),
                            "media":  r.get("media"),
                        }
                        for r in (data.get("records") or [])
                    ],
                })
        except Exception as e:
            return self.format_result({}, [f"IntelX request failed: {e}"])
