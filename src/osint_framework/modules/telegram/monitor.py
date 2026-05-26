"""Telegram public channel monitoring for keywords and credential patterns."""

from __future__ import annotations

import re
from typing import Any

import aiohttp
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule


class TelegramMonitorModule(BaseOSINTModule):
    """Monitor public Telegram channels/groups for keywords and credential patterns."""

    CREDENTIAL_PATTERNS = {
        "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "password": r"(?i)(password|passwd|pwd|pass)\s*[:=]\s*[^\s]+",
        "api_key": r"(?i)(api[_-]?key|apikey|api[_-]?token)\s*[:=]\s*[^\s]+",
        "connection_string": r"(?i)(mongodb|mysql|postgres|redis|elasticsearch)://[^\s]+",
        "btc_address": r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\bbc1[a-z0-9]{39,59}\b",
        "eth_address": r"\b0x[a-fA-F0-9]{40}\b",
        "private_key": r"(?i)(private[_-]?key|privkey|secret[_-]?key)\s*[:=]\s*[^\s]+",
        "aws_key": r"AKIA[0-9A-Z]{16}",
        "github_token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "slack_token": r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}(-[a-zA-Z0-9]{24})?",
        "jwt_token": r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
    }

    def __init__(self, config: Any) -> None:
        super().__init__("telegram_monitor", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        keywords = kwargs.get("keywords", [target])
        channel_url = kwargs.get("channel_url", "")
        max_messages = kwargs.get("max_messages", 100)
        detect_credentials = kwargs.get("detect_credentials", True)

        results = {
            "channel": channel_url or target,
            "keywords": keywords,
            "messages": [],
            "credential_alerts": [],
            "total_messages": 0,
            "matched_messages": 0,
        }

        if not channel_url:
            return self.format_result(results, ["Channel URL is required"])

        # Fetch channel messages via tgstat or similar public aggregator
        try:
            messages = await self._fetch_messages(channel_url, max_messages)

            for msg in messages:
                matched = False
                matched_keywords = []

                # Check keywords
                for keyword in keywords:
                    if keyword.lower() in msg.get("text", "").lower():
                        matched = True
                        matched_keywords.append(keyword)

                # Check credential patterns
                credential_alerts = []
                if detect_credentials:
                    for pattern_name, pattern in self.CREDENTIAL_PATTERNS.items():
                        matches = re.findall(pattern, msg.get("text", ""))
                        if matches:
                            credential_alerts.append({
                                "pattern": pattern_name,
                                "matches": matches,
                                "message_preview": msg.get("text", "")[:200],
                            })

                if matched or credential_alerts:
                    results["messages"].append({
                        "text": msg.get("text", "")[:500],
                        "date": msg.get("date"),
                        "author": msg.get("author"),
                        "matched_keywords": matched_keywords,
                        "credential_alerts": credential_alerts,
                    })
                    results["matched_messages"] += 1

                results["total_messages"] += 1

            results["credential_alerts"] = [
                alert for msg in results["messages"] for alert in msg.get("credential_alerts", [])
            ]

        except Exception as e:
            return self.format_result(results, [f"Monitoring failed: {str(e)}"])

        return self.format_result(results)

    async def _fetch_messages(self, channel_url: str, max_messages: int) -> list[dict]:
        messages = []
        try:
            # Use tgstat for public channel message extraction
            async with aiohttp.ClientSession() as session:
                async with session.get(channel_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        soup = BeautifulSoup(text, "html.parser")

                        # Extract message elements (structure varies by site)
                        msg_elements = soup.find_all("div", class_="post-text") or soup.find_all("div", class_="message-text")

                        for elem in msg_elements[:max_messages]:
                            messages.append({
                                "text": elem.get_text(strip=True),
                                "date": None,
                                "author": None,
                            })
        except Exception:
            pass

        return messages
