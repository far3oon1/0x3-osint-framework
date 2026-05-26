"""Dark web search via Ahmia.fi clearnet gateway."""

from __future__ import annotations

from typing import Any

import aiohttp
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule


class DarkwebSearchModule(BaseOSINTModule):
    """Search dark web via Ahmia.fi (clearnet accessible) with optional Tor verification."""

    def __init__(self, config: Any) -> None:
        super().__init__("darkweb_search", config)
        self.ahmia_url = "https://ahmia.fi"

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        max_results = kwargs.get("max_results", 50)
        verify_tor = kwargs.get("verify_tor", False)

        results = {
            "query": target,
            "total_found": 0,
            "results": [],
            "tor_verified": False,
        }

        try:
            async with aiohttp.ClientSession() as session:
                # Search Ahmia
                search_url = f"{self.ahmia_url}/search/?q={target}"
                async with session.get(search_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        soup = BeautifulSoup(text, "html.parser")

                        # Extract results
                        result_items = soup.find_all("li", class_="result")

                        for item in result_items[:max_results]:
                            link = item.find("a", href=True)
                            title_elem = item.find("h4")
                            desc_elem = item.find("p")

                            if link:
                                onion_url = link.get("href", "")
                                title = title_elem.get_text(strip=True) if title_elem else "No title"
                                description = desc_elem.get_text(strip=True) if desc_elem else ""

                                result = {
                                    "onion_url": onion_url,
                                    "title": title,
                                    "description": description,
                                    "source": "ahmia.fi",
                                }

                                # Optional Tor verification
                                if verify_tor and self.config.tor.enabled:
                                    tor_check = await self._verify_onion(onion_url)
                                    result["tor_status"] = tor_check

                                results["results"].append(result)

                        results["total_found"] = len(results["results"])
                    else:
                        return self.format_result({}, [f"Ahmia returned HTTP {resp.status}"])
        except Exception as e:
            return self.format_result({}, [f"Search failed: {str(e)}"])

        return self.format_result(results)

    async def _verify_onion(self, onion_url: str) -> dict[str, Any]:
        try:
            from ...core.tor_manager import TorManager
            tor = TorManager(self.config)
            async with tor.request("GET", onion_url) as resp:
                return {
                    "accessible": resp.status == 200,
                    "status_code": resp.status,
                }
        except Exception as e:
            return {"accessible": False, "error": str(e)}
