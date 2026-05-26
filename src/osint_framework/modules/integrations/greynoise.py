"""GreyNoise integration for IP noise and RIOT classification."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class GreyNoiseModule(BaseOSINTModule):
    """GreyNoise IP noise/RIOT classification and GNQL query search."""

    def __init__(self, config: Any) -> None:
        super().__init__("integrations_greynoise", config)
        self.api_key = config.greynoise_api_key
        self.base_url = "https://api.greynoise.io/v3"

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["GreyNoise API key not configured"])

        action = kwargs.get("action", "ip")

        if action == "ip":
            return await self._check_ip(target)
        elif action == "riot":
            return await self._check_riot(target)
        elif action == "gnql":
            return await self._gnql_search(target)
        elif action == "context":
            return await self._ip_context(target)
        else:
            return self.format_result({}, [f"Unknown action: {action}"])

    async def _check_ip(self, ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/community/{ip}",
                    headers={"key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "ip": ip,
                        "noise": data.get("noise", False),
                        "riot": data.get("riot", False),
                        "classification": data.get("classification"),
                        "name": data.get("name"),
                        "link": data.get("link"),
                        "last_seen": data.get("last_seen"),
                        "message": data.get("message"),
                    })
                elif resp.status_code == 404:
                    return self.format_result({
                        "ip": ip,
                        "noise": False,
                        "riot": False,
                        "message": "IP not observed",
                    })
                return self.format_result({}, [f"GreyNoise returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"GreyNoise check failed: {str(e)}"])

    async def _check_riot(self, ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"https://api.greynoise.io/v3/riot/{ip}",
                    headers={"key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "ip": ip,
                        "riot": data.get("riot", False),
                        "category": data.get("category"),
                        "name": data.get("name"),
                        "description": data.get("description"),
                        "explanation": data.get("explanation"),
                        "reference": data.get("reference"),
                        "trust_level": data.get("trust_level"),
                        "last_updated": data.get("last_updated"),
                    })
                return self.format_result({}, [f"RIOT check failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"RIOT check failed: {str(e)}"])

    async def _gnql_search(self, query: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/experiments/gnql",
                    params={"query": query, "size": 100},
                    headers={"key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "query": query,
                        "total": data.get("count"),
                        "data": data.get("data", []),
                    })
                return self.format_result({}, [f"GNQL search failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"GNQL search failed: {str(e)}"])

    async def _ip_context(self, ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/noise/context/{ip}",
                    headers={"key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "ip": ip,
                        "seen": data.get("seen", False),
                        "classification": data.get("classification"),
                        "first_seen": data.get("first_seen"),
                        "last_seen": data.get("last_seen"),
                        "actor": data.get("actor"),
                        "tags": data.get("tags", []),
                        "metadata": data.get("metadata", {}),
                        "raw_data": data.get("raw_data", {}),
                        "bot": data.get("bot", False),
                        "vpn": data.get("vpn", False),
                        "tor": data.get("tor", False),
                        "proxy": data.get("proxy", False),
                        "spoofable": data.get("spoofable", False),
                    })
                return self.format_result({}, [f"Context lookup failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Context lookup failed: {str(e)}"])
