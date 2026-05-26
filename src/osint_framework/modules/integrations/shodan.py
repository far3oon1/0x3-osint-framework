"""Shodan integration module for internet host intelligence."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class ShodanModule(BaseOSINTModule):
    """Shodan host lookup, dork search, DNS, and exploit search."""

    def __init__(self, config: Any) -> None:
        super().__init__("integrations_shodan", config)
        self.api_key = config.shodan_api_key
        self.base_url = "https://api.shodan.io"

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["Shodan API key not configured"])

        action = kwargs.get("action", "host")

        if action == "host":
            return await self._host_lookup(target)
        elif action == "search":
            return await self._search(target)
        elif action == "dns_resolve":
            return await self._dns_resolve(target)
        elif action == "dns_reverse":
            return await self._dns_reverse(target)
        elif action == "exploits":
            return await self._exploit_search(target)
        else:
            return self.format_result({}, [f"Unknown action: {action}"])

    async def _host_lookup(self, ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/shodan/host/{ip}",
                    params={"key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "ip": data.get("ip_str"),
                        "ports": [s.get("port") for s in data.get("data", [])],
                        "services": [
                            {
                                "port": s.get("port"),
                                "banner": s.get("data", "")[:500],
                                "product": s.get("product"),
                                "version": s.get("version"),
                                "cpe": s.get("cpe"),
                                "vulns": s.get("vulns", []),
                                "os": s.get("os"),
                                "isp": s.get("isp"),
                                "org": s.get("org"),
                                "asn": s.get("asn"),
                                "hostnames": s.get("hostnames", []),
                                "domains": s.get("domains", []),
                                "location": s.get("location"),
                                "last_update": s.get("timestamp"),
                            }
                            for s in data.get("data", [])
                        ],
                        "vulnerabilities": data.get("vulns", []),
                        "total_services": len(data.get("data", [])),
                        "tags": data.get("tags", []),
                        "hostnames": data.get("hostnames", []),
                        "domains": data.get("domains", []),
                        "city": data.get("city"),
                        "region_code": data.get("region_code"),
                        "area_code": data.get("area_code"),
                        "longitude": data.get("longitude"),
                        "latitude": data.get("latitude"),
                        "country_code": data.get("country_code"),
                        "country_name": data.get("country_name"),
                    })
                elif resp.status_code == 404:
                    return self.format_result({"ip": ip, "found": False})
                else:
                    return self.format_result({}, [f"Shodan returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Shodan lookup failed: {str(e)}"])

    async def _search(self, query: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/shodan/host/search",
                    params={"key": self.api_key, "query": query},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "query": query,
                        "total": data.get("total"),
                        "matches": [
                            {
                                "ip": m.get("ip_str"),
                                "port": m.get("port"),
                                "product": m.get("product"),
                                "org": m.get("org"),
                                "isp": m.get("isp"),
                                "hostnames": m.get("hostnames"),
                                "location": m.get("location"),
                                "last_seen": m.get("timestamp"),
                            }
                            for m in data.get("matches", [])
                        ],
                    })
                return self.format_result({}, [f"Shodan search failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Shodan search failed: {str(e)}"])

    async def _dns_resolve(self, hostname: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/dns/resolve",
                    params={"key": self.api_key, "hostnames": hostname},
                    timeout=30,
                )
                if resp.status_code == 200:
                    return self.format_result(resp.json())
                return self.format_result({}, [f"DNS resolve failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"DNS resolve failed: {str(e)}"])

    async def _dns_reverse(self, ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/dns/reverse",
                    params={"key": self.api_key, "ips": ip},
                    timeout=30,
                )
                if resp.status_code == 200:
                    return self.format_result(resp.json())
                return self.format_result({}, [f"DNS reverse failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"DNS reverse failed: {str(e)}"])

    async def _exploit_search(self, query: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/shodan/exploit/search",
                    params={"key": self.api_key, "query": query},
                    timeout=30,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return self.format_result({
                        "query": query,
                        "total": data.get("total"),
                        "matches": data.get("matches", []),
                    })
                return self.format_result({}, [f"Exploit search failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Exploit search failed: {str(e)}"])
