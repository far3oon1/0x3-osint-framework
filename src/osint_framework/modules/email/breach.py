"""Email breach lookup module via HIBP and XposedOrNot."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class EmailBreachModule(BaseOSINTModule):
    """Check email against breach databases: Have I Been Pwned and XposedOrNot."""

    def __init__(self, config: Any) -> None:
        super().__init__("email_breach", config)
        self.hibp_key = config.hibp_api_key

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.validate_target(target):
            return self.format_result({}, ["Invalid email target"])

        results = {
            "email": target,
            "breaches": [],
            "pastes": [],
            "total_breaches": 0,
            "total_pastes": 0,
            "sources": {},
        }
        errors = []

        # 1. HIBP Breaches
        if self.hibp_key:
            hibp_result = await self._check_hibp(target)
            if hibp_result.get("success"):
                results["breaches"].extend(hibp_result.get("breaches", []))
                results["sources"]["hibp"] = len(hibp_result.get("breaches", []))
            else:
                errors.append(f"HIBP: {hibp_result.get('error', 'Unknown error')}")

        # 2. HIBP Pastes
        if self.hibp_key:
            paste_result = await self._check_pastes(target)
            if paste_result.get("success"):
                results["pastes"].extend(paste_result.get("pastes", []))
                results["sources"]["hibp_pastes"] = len(paste_result.get("pastes", []))

        # 3. XposedOrNot (free fallback)
        xon_result = await self._check_xposedornot(target)
        if xon_result.get("success"):
            results["breaches"].extend(xon_result.get("breaches", []))
            results["sources"]["xposedornot"] = len(xon_result.get("breaches", []))

        # Deduplicate
        seen = set()
        unique_breaches = []
        for b in results["breaches"]:
            key = b.get("name", b.get("breach", ""))
            if key and key not in seen:
                seen.add(key)
                unique_breaches.append(b)

        results["breaches"] = unique_breaches
        results["total_breaches"] = len(unique_breaches)
        results["total_pastes"] = len(results["pastes"])

        return self.format_result(results, errors)

    async def _check_hibp(self, email: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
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
                                "name": b.get("Name"),
                                "title": b.get("Title"),
                                "domain": b.get("Domain"),
                                "breach_date": b.get("BreachDate"),
                                "added_date": b.get("AddedDate"),
                                "description": b.get("Description"),
                                "data_classes": b.get("DataClasses", []),
                                "is_verified": b.get("IsVerified", False),
                                "is_sensitive": b.get("IsSensitive", False),
                                "is_retired": b.get("IsRetired", False),
                                "is_spam_list": b.get("IsSpamList", False),
                                "is_subscription_free": b.get("IsSubscriptionFree", False),
                            }
                            for b in breaches
                        ]
                    }
                else:
                    return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _check_pastes(self, email: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"https://haveibeenpwned.com/api/v3/pasteaccount/{email}",
                    headers={
                        "hibp-api-key": self.hibp_key,
                        "user-agent": "0x3-OSINT-Framework",
                    },
                    timeout=30,
                )

                if resp.status_code == 404:
                    return {"success": True, "pastes": []}
                elif resp.status_code == 200:
                    pastes = resp.json()
                    return {
                        "success": True,
                        "pastes": [
                            {
                                "source": p.get("Source"),
                                "id": p.get("Id"),
                                "title": p.get("Title"),
                                "date": p.get("Date"),
                                "email_count": p.get("EmailCount"),
                            }
                            for p in pastes
                        ]
                    }
                else:
                    return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _check_xposedornot(self, email: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"https://api.xposedornot.com/v1/check-email/{email}",
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json()
                    if data.get("search"):
                        breaches = data.get("breaches", [])
                        return {
                            "success": True,
                            "breaches": [
                                {
                                    "name": b,
                                    "source": "XposedOrNot",
                                }
                                for b in breaches
                            ]
                        }
                    return {"success": True, "breaches": []}
                else:
                    return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}
