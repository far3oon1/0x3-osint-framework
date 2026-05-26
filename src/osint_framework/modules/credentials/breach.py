"""Credential breach monitoring via multiple sources."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class CredsBreachModule(BaseOSINTModule):
    """Multi-source breach database search: HIBP + Dehashed APIs."""

    def __init__(self, config: Any) -> None:
        super().__init__("creds_breach", config)
        self.hibp_key = config.hibp_api_key
        self.dehashed_key = config.dehashed_api_key

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        search_type = kwargs.get("type", "email")  # email, username, domain, ip, phone, password

        results = {
            "target": target,
            "search_type": search_type,
            "breaches": [],
            "total_breaches": 0,
            "sources": {},
        }
        errors = []

        # 1. HIBP (if key available)
        if self.hibp_key and search_type in ["email", "username"]:
            hibp_result = await self._check_hibp(target)
            if hibp_result.get("success"):
                results["breaches"].extend(hibp_result.get("breaches", []))
                results["sources"]["hibp"] = len(hibp_result.get("breaches", []))
            else:
                errors.append(f"HIBP: {hibp_result.get('error', 'Unknown')}")

        # 2. Dehashed (if key available)
        if self.dehashed_key:
            dehashed_result = await self._check_dehashed(target, search_type)
            if dehashed_result.get("success"):
                results["breaches"].extend(dehashed_result.get("breaches", []))
                results["sources"]["dehashed"] = len(dehashed_result.get("breaches", []))
            else:
                errors.append(f"Dehashed: {dehashed_result.get('error', 'Unknown')}")

        # Deduplicate
        seen = set()
        unique = []
        for b in results["breaches"]:
            key = f"{b.get('source', '')}:{b.get('email', '')}:{b.get('username', '')}"
            if key not in seen:
                seen.add(key)
                unique.append(b)

        results["breaches"] = unique
        results["total_breaches"] = len(unique)

        return self.format_result(results, errors)

    async def _check_hibp(self, target: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"https://haveibeenpwned.com/api/v3/breachedaccount/{target}",
                    headers={
                        "hibp-api-key": self.hibp_key,
                        "user-agent": "0x3-OSINT-Framework",
                    },
                    timeout=30,
                )

                if resp.status_code == 404:
                    return {"success": True, "breaches": []}
                elif resp.status_code == 200:
                    breaches = resp.json()
                    return {
                        "success": True,
                        "breaches": [
                            {
                                "source": "HIBP",
                                "name": b.get("Name"),
                                "title": b.get("Title"),
                                "domain": b.get("Domain"),
                                "breach_date": b.get("BreachDate"),
                                "added_date": b.get("AddedDate"),
                                "description": b.get("Description"),
                                "data_classes": b.get("DataClasses", []),
                                "is_verified": b.get("IsVerified"),
                                "is_sensitive": b.get("IsSensitive"),
                            }
                            for b in breaches
                        ]
                    }
                return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _check_dehashed(self, target: str, search_type: str) -> dict[str, Any]:
        try:
            import base64
            credentials = base64.b64encode(f"{self.dehashed_key}:".encode()).decode()

            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    "https://api.dehashed.com/search",
                    params={"query": target, "size": 100},
                    headers={
                        "Authorization": f"Basic {credentials}",
                        "Accept": "application/json",
                    },
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    entries = data.get("entries", [])
                    return {
                        "success": True,
                        "breaches": [
                            {
                                "source": "Dehashed",
                                "email": e.get("email"),
                                "username": e.get("username"),
                                "password": e.get("password"),
                                "hashed_password": e.get("hashed_password"),
                                "hash_type": e.get("hash_type"),
                                "ip_address": e.get("ip_address"),
                                "name": e.get("name"),
                                "address": e.get("address"),
                                "phone": e.get("phone"),
                                "database_name": e.get("database_name"),
                                "breach_date": e.get("breach_date"),
                            }
                            for e in entries
                        ]
                    }
                return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}
