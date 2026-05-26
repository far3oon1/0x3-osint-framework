"""Telegram user/phone OSINT module."""

from __future__ import annotations

from typing import Any

import aiohttp

from ...core.base import BaseOSINTModule


class TelegramProfileModule(BaseOSINTModule):
    """Phone number Telegram registration check, username resolution, group enumeration."""

    def __init__(self, config: Any) -> None:
        super().__init__("telegram_profile", config)
        self.api_id = getattr(config, "telegram_api_id", None)
        self.api_hash = getattr(config, "telegram_api_hash", None)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        search_type = kwargs.get("type", "username")  # username, phone, group

        results = {
            "target": target,
            "search_type": search_type,
            "found": False,
            "profile": {},
        }

        if search_type == "username":
            return await self._check_username(target)
        elif search_type == "phone":
            return await self._check_phone(target)
        elif search_type == "group":
            return await self._enumerate_group(target)
        else:
            return self.format_result(results, [f"Unknown search type: {search_type}"])

    async def _check_username(self, username: str) -> dict[str, Any]:
        try:
            # Check via telegram.me
            async with aiohttp.ClientSession() as session:
                url = f"https://telegram.me/{username}"
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    text = await resp.text()

                    if resp.status == 200:
                        if "If you have Telegram, you can contact" in text:
                            return self.format_result({
                                "username": username,
                                "found": True,
                                "type": "user",
                                "url": url,
                                "has_profile": True,
                            })
                        elif " subscribers" in text or " members" in text:
                            # Extract member count if available
                            import re
                            member_match = re.search(r"(\d+[KMB]?)\s+(subscribers|members)", text)
                            return self.format_result({
                                "username": username,
                                "found": True,
                                "type": "channel_or_group",
                                "url": url,
                                "member_count": member_match.group(1) if member_match else "unknown",
                            })

                    return self.format_result({
                        "username": username,
                        "found": False,
                        "type": "unknown",
                    })
        except Exception as e:
            return self.format_result({
                "username": username,
                "found": False,
            }, [f"Username check failed: {str(e)}"])

    async def _check_phone(self, phone: str) -> dict[str, Any]:
        # Phone checks require Telegram API access
        # This is a placeholder - real implementation needs MTProto
        return self.format_result({
            "phone": phone,
            "found": False,
            "note": "Phone lookup requires Telegram MTProto API access",
        }, ["Phone lookup not implemented without API credentials"])

    async def _enumerate_group(self, group_url: str) -> dict[str, Any]:
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(group_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        text = await resp.text()

                        # Extract basic group info
                        from bs4 import BeautifulSoup
                        soup = BeautifulSoup(text, "html.parser")
                        title = soup.find("title")

                        return self.format_result({
                            "group_url": group_url,
                            "found": True,
                            "title": title.get_text(strip=True) if title else "Unknown",
                            "type": "group_or_channel",
                        })

                    return self.format_result({
                        "group_url": group_url,
                        "found": False,
                    })
        except Exception as e:
            return self.format_result({
                "group_url": group_url,
                "found": False,
            }, [f"Group enumeration failed: {str(e)}"])
