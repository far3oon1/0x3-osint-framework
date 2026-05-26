"""NHTSA VIN decoder — free, no key required."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class VinNhtsaModule(BaseOSINTModule):
    def __init__(self, config: Any) -> None:
        super().__init__("vin_nhtsa", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=15) as c:
                r = await c.get(
                    f"https://vpic.nhtsa.dot.gov/api/vehicles/"
                    f"DecodeVinValues/{target}",
                    params={"format": "json"},
                )
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"NHTSA HTTP {r.status_code}"]
                    )
                data = r.json()
                results = (data.get("Results") or [{}])[0]
                # Strip empty fields so the result is readable.
                results = {k: v for k, v in results.items() if v}
                return self.format_result(results)
        except Exception as e:
            return self.format_result({}, [f"NHTSA request failed: {e}"])
