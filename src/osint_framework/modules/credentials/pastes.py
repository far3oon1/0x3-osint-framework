"""Paste site monitoring for exposed credentials."""

from __future__ import annotations

from typing import Any

import aiohttp
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule


class CredsPastesModule(BaseOSINTModule):
    """Monitor paste sites for keyword matches and exposed credentials."""

    PASTE_SITES = {
        "pastebin": "https://pastebin.com/archive",
        "paste_ee": "https://paste.ee",
        "dpaste": "https://dpaste.com",
    }

    def __init__(self, config: Any) -> None:
        super().__init__("creds_pastes", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        keywords = kwargs.get("keywords", [target])
        sites = kwargs.get("sites", ["pastebin"])
        max_results = kwargs.get("max_results", 50)

        results = {
            "keywords": keywords,
            "sites_searched": sites,
            "pastes": [],
            "total_found": 0,
        }

        for site in sites:
            if site == "pastebin":
                pastes = await self._search_pastebin(keywords, max_results)
                results["pastes"].extend(pastes)
            # Add more paste sites as needed

        results["total_found"] = len(results["pastes"])
        return self.format_result(results)

    async def _search_pastebin(self, keywords: list[str], max_results: int) -> list[dict]:
        found = []
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://pastebin.com/archive",
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        soup = BeautifulSoup(text, "html.parser")

                        # Extract recent paste IDs
                        links = soup.find_all("a", href=True)
                        paste_ids = []

                        for link in links:
                            href = link.get("href", "")
                            if href.startswith("/") and len(href) == 9:  # paste ID format
                                paste_ids.append(href[1:])

                        # Check each paste for keywords
                        for paste_id in paste_ids[:max_results]:
                            try:
                                async with session.get(
                                    f"https://pastebin.com/raw/{paste_id}",
                                    timeout=aiohttp.ClientTimeout(total=10)
                                ) as paste_resp:
                                    if paste_resp.status == 200:
                                        content = await paste_resp.text()
                                        for keyword in keywords:
                                            if keyword.lower() in content.lower():
                                                # Extract context
                                                idx = content.lower().find(keyword.lower())
                                                context_start = max(0, idx - 100)
                                                context_end = min(len(content), idx + len(keyword) + 100)
                                                context = content[context_start:context_end]

                                                found.append({
                                                    "site": "pastebin",
                                                    "paste_id": paste_id,
                                                    "url": f"https://pastebin.com/{paste_id}",
                                                    "keyword": keyword,
                                                    "context": context,
                                                    "date": None,  # Would need to scrape paste page for date
                                                })
                                                break
                            except Exception:
                                continue
        except Exception:
            pass

        return found
