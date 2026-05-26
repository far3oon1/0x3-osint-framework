"""Dehashed integration for credential breach search."""

from __future__ import annotations

import base64
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class DehashedModule(BaseOSINTModule):
    """Dehashed credential breach search by email, username, IP, domain, name, phone, or password hash."""

    def __init__(self, config: Any) -> None:
        super().__init__("integrations_dehashed", config)
        self.api_key = config.dehashed_api_key
        self.base_url = "https://api.dehashed.com"

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["Dehashed API key not configured"])

        search_type = kwargs.get("type", "email")
        size = kwargs.get("size", 100)

        try:
            credentials = base64.b64encode(f"{self.api_key}:".encode()).decode()

            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/search",
                    params={"query": target, "size": size},
                    headers={
                        "Authorization": f"Basic {credentials}",
                        "Accept": "application/json",
                    },
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    entries = data.get("entries", [])

                    return self.format_result({
                        "query": target,
                        "search_type": search_type,
                        "total": data.get("total", 0),
                        "entries": [
                            {
                                "id": e.get("id"),
                                "email": e.get("email"),
                                "username": e.get("username"),
                                "password": e.get("password"),
                                "hashed_password": e.get("hashed_password"),
                                "hash_type": e.get("hash_type"),
                                "ip_address": e.get("ip_address"),
                                "name": e.get("name"),
                                "vin": e.get("vin"),
                                "address": e.get("address"),
                                "phone": e.get("phone"),
                                "database_name": e.get("database_name"),
                                "breach_date": e.get("breach_date"),
                                "obtained_at": e.get("obtained_at"),
                            }
                            for e in entries
                        ],
                    })
                elif resp.status_code == 401:
                    return self.format_result({}, ["Invalid Dehashed API key"])
                else:
                    return self.format_result({}, [f"Dehashed returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Dehashed search failed: {str(e)}"])
