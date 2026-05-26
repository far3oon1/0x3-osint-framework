"""Censys integration for internet host and certificate search."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class CensysModule(BaseOSINTModule):
    """Censys internet host/cert search with detailed service info and change tracking."""

    def __init__(self, config: Any) -> None:
        super().__init__("integrations_censys", config)
        self.api_id = config.censys_api_id
        self.api_secret = config.censys_api_secret
        self.base_url = "https://search.censys.io/api/v2"

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_id or not self.api_secret:
            return self.format_result({}, ["Censys API credentials not configured"])

        action = kwargs.get("action", "hosts")

        if action == "hosts":
            return await self._search_hosts(target)
        elif action == "certificates":
            return await self._search_certificates(target)
        elif action == "host_details":
            return await self._host_details(target)
        elif action == "view":
            return await self._view_host(target)
        else:
            return self.format_result({}, [f"Unknown action: {action}"])

    async def _search_hosts(self, query: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/hosts/search",
                    params={"q": query, "per_page": 100},
                    auth=(self.api_id, self.api_secret),
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "query": query,
                        "total": data.get("result", {}).get("total"),
                        "hits": [
                            {
                                "ip": h.get("ip"),
                                "services": [
                                    {
                                        "port": s.get("port"),
                                        "service_name": s.get("service_name"),
                                        "transport_protocol": s.get("transport_protocol"),
                                        "software": s.get("software", []),
                                        "banner": s.get("banner"),
                                    }
                                    for s in h.get("services", [])
                                ],
                                "location": h.get("location"),
                                "autonomous_system": h.get("autonomous_system"),
                                "last_updated_at": h.get("last_updated_at"),
                            }
                            for h in data.get("result", {}).get("hits", [])
                        ],
                    })
                return self.format_result({}, [f"Censys returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Censys search failed: {str(e)}"])

    async def _search_certificates(self, query: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/certificates/search",
                    params={"q": query, "per_page": 100},
                    auth=(self.api_id, self.api_secret),
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "query": query,
                        "total": data.get("result", {}).get("total"),
                        "hits": data.get("result", {}).get("hits", []),
                    })
                return self.format_result({}, [f"Censys returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Certificate search failed: {str(e)}"])

    async def _host_details(self, ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/hosts/{ip}",
                    auth=(self.api_id, self.api_secret),
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("result", {})
                    return self.format_result({
                        "ip": ip,
                        "services": data.get("services", []),
                        "location": data.get("location"),
                        "autonomous_system": data.get("autonomous_system"),
                        "dns": data.get("dns", {}),
                        "last_updated_at": data.get("last_updated_at"),
                    })
                return self.format_result({}, [f"Censys returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Host details failed: {str(e)}"])

    async def _view_host(self, ip: str) -> dict[str, Any]:
        return await self._host_details(ip)
