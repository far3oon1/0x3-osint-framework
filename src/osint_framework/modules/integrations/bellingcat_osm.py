"""Bellingcat OSM Search — uses Nominatim (OpenStreetMap) directly.

The Bellingcat search UI sits on top of OpenStreetMap's Overpass / Nominatim
APIs; we can query Nominatim directly, no key needed (respect the 1 req/s
fair-use policy)."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class BellingcatOsmModule(BaseOSINTModule):
    BASE = "https://nominatim.openstreetmap.org/search"

    def __init__(self, config: Any) -> None:
        super().__init__("bellingcat_osm", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(
                timeout=15,
                headers={"User-Agent": "0x3-osint-framework/1.0"},
            ) as c:
                r = await c.get(self.BASE, params={
                    "q": target, "format": "json", "limit": 25,
                    "addressdetails": 1,
                })
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"Nominatim HTTP {r.status_code}"]
                    )
                results = r.json()
                return self.format_result({
                    "count": len(results),
                    "places": [
                        {
                            "name":     p.get("display_name"),
                            "type":     p.get("type"),
                            "category": p.get("class"),
                            "lat":      p.get("lat"),
                            "lon":      p.get("lon"),
                            "osm_url":
                                f"https://www.openstreetmap.org/"
                                f"{p.get('osm_type')}/{p.get('osm_id')}",
                        }
                        for p in results
                    ],
                })
        except Exception as e:
            return self.format_result({}, [f"Nominatim request failed: {e}"])
