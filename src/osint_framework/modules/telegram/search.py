"""Telegram channel and user search module."""

from __future__ import annotations

from typing import Any

import aiohttp
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule


class TelegramSearchModule(BaseOSINTModule):
    """Search for Telegram channels and users by keyword."""

    def __init__(self, config: Any) -> None:
        super().__init__("telegram_search", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        max_results = kwargs.get("max_results", 50)

        results = {
            "query": target,
            "channels": [],
            "users": [],
            "total_found": 0,
        }

        # Search via tgstat.com (public Telegram analytics)
        try:
            async with aiohttp.ClientSession() as session:
                search_url = f"https://tgstat.com/search?q={target}"
                async with session.get(search_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        soup = BeautifulSoup(text, "html.parser")

                        # Extract channel results
                        channel_items = soup.find_all("div", class_="channel-item")
                        for item in channel_items[:max_results]:
                            link = item.find("a", href=True)
                            title = item.find("div", class_="channel-title")
                            desc = item.find("div", class_="channel-description")
                            subs = item.find("div", class_="channel-subscribers")

                            if link:
                                results["channels"].append({
                                    "url": link.get("href", ""),
                                    "title": title.get_text(strip=True) if title else "",
                                    "description": desc.get_text(strip=True) if desc else "",
                                    "subscribers": subs.get_text(strip=True) if subs else "",
                                })
        except Exception as e:
            pass

        # Also try telegram.me search
        try:
            async with aiohttp.ClientSession() as session:
                url = f"https://telegram.me/{target}"
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        if "If you have Telegram, you can contact" in text:
                            results["users"].append({
                                "username": target,
                                "url": url,
                                "type": "user",
                            })
                        elif " subscribers" in text or " members" in text:
                            results["channels"].append({
                                "username": target,
                                "url": url,
                                "type": "channel/group",
                            })
        except Exception:
            pass

        results["total_found"] = len(results["channels"]) + len(results["users"])
        return self.format_result(results)
