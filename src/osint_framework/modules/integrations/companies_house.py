"""UK Companies House — free API (requires free key)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class CompaniesHouseModule(BaseOSINTModule):
    BASE = "https://api.company-information.service.gov.uk"

    def __init__(self, config: Any) -> None:
        super().__init__("companies_house", config)
        self.api_key = (
            getattr(config, "companies_house_api_key", None)
            or os.getenv("COMPANIES_HOUSE_API_KEY")
        )

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["COMPANIES_HOUSE_API_KEY not set"])
        try:
            async with httpx.AsyncClient(
                timeout=20, auth=(self.api_key, "")
            ) as c:
                r = await c.get(f"{self.BASE}/search/companies",
                                params={"q": target, "items_per_page": 25})
                if r.status_code != 200:
                    return self.format_result(
                        {}, [f"Companies House HTTP {r.status_code}"]
                    )
                data = r.json()
                return self.format_result({
                    "total": data.get("total_results"),
                    "companies": [
                        {
                            "company_number": c.get("company_number"),
                            "title":          c.get("title"),
                            "address":        c.get("address_snippet"),
                            "status":         c.get("company_status"),
                            "type":           c.get("company_type"),
                            "incorporated":   c.get("date_of_creation"),
                            "url":
                                f"https://find-and-update.company-information."
                                f"service.gov.uk/company/{c.get('company_number')}",
                        }
                        for c in (data.get("items") or [])
                    ],
                })
        except Exception as e:
            return self.format_result(
                {}, [f"Companies House request failed: {e}"]
            )
