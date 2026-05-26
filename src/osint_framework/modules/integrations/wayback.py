"""Internet Archive Wayback Machine — free CDX API (no key)."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class WaybackModule(BaseOSINTModule):
    def __init__(self, config: Any) -> None:
        super().__init__("wayback", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=30) as c:
                r = await c.get(
                    "https://web.archive.org/cdx/search/cdx",
                    params={
                        "url": target,
                        "output": "json",
                        "limit": 100,
                        "fl": "timestamp,original,statuscode,mimetype",
                    },
                )
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"Wayback HTTP {r.status_code}"]
                    )
                rows = r.json()
                if not rows:
                    return self.format_result({"snapshots": [], "total": 0})
                header, *data = rows
                snaps = [
                    {
                        "timestamp": row[0],
                        "url":       row[1],
                        "status":    row[2],
                        "mime":      row[3],
                        "snapshot":
                            f"https://web.archive.org/web/{row[0]}/{row[1]}",
                    }
                    for row in data
                ]
                return self.format_result({
                    "total":     len(snaps),
                    "earliest":  snaps[0]["timestamp"] if snaps else None,
                    "latest":    snaps[-1]["timestamp"] if snaps else None,
                    "snapshots": snaps[-50:],
                })
        except Exception as e:
            return self.format_result({}, [f"Wayback request failed: {e}"])
