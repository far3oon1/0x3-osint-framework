"""Hunter.io integration for email discovery and verification."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class HunterModule(BaseOSINTModule):
    """Hunter.io domain email search, email finder, and email verifier."""

    def __init__(self, config: Any) -> None:
        super().__init__("integrations_hunter", config)
        self.api_key = config.hunter_api_key
        self.base_url = "https://api.hunter.io/v2"

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["Hunter.io API key not configured"])

        action = kwargs.get("action", "domain_search")

        if action == "domain_search":
            return await self._domain_search(target)
        elif action == "email_finder":
            return await self._email_finder(target, kwargs)
        elif action == "email_verifier":
            return await self._email_verifier(target)
        elif action == "email_count":
            return await self._email_count(target)
        else:
            return self.format_result({}, [f"Unknown action: {action}"])

    async def _domain_search(self, domain: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/domain-search",
                    params={"domain": domain, "api_key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    return self.format_result({
                        "domain": domain,
                        "pattern": data.get("pattern"),
                        "total": data.get("total"),
                        "emails": [
                            {
                                "value": e.get("value"),
                                "type": e.get("type"),
                                "confidence": e.get("confidence"),
                                "first_name": e.get("first_name"),
                                "last_name": e.get("last_name"),
                                "position": e.get("position"),
                                "seniority": e.get("seniority"),
                                "department": e.get("department"),
                                "linkedin": e.get("linkedin"),
                                "twitter": e.get("twitter"),
                                "phone_number": e.get("phone_number"),
                                "verification": e.get("verification", {}).get("status"),
                                "sources": [s.get("uri") for s in e.get("sources", [])],
                            }
                            for e in data.get("emails", [])
                        ],
                    })
                return self.format_result({}, [f"Hunter returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Hunter domain search failed: {str(e)}"])

    async def _email_finder(self, target: str, kwargs: dict) -> dict[str, Any]:
        first_name = kwargs.get("first_name")
        last_name = kwargs.get("last_name")
        domain = kwargs.get("domain")

        if not all([first_name, last_name, domain]):
            return self.format_result({}, ["first_name, last_name, and domain are required"])

        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/email-finder",
                    params={
                        "domain": domain,
                        "first_name": first_name,
                        "last_name": last_name,
                        "api_key": self.api_key,
                    },
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    return self.format_result({
                        "first_name": first_name,
                        "last_name": last_name,
                        "domain": domain,
                        "email": data.get("email"),
                        "score": data.get("score"),
                        "sources": [s.get("uri") for s in data.get("sources", [])],
                        "verification": data.get("verification", {}).get("status"),
                    })
                return self.format_result({}, [f"Hunter returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Email finder failed: {str(e)}"])

    async def _email_verifier(self, email: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/email-verifier",
                    params={"email": email, "api_key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    return self.format_result({
                        "email": email,
                        "result": data.get("result"),
                        "score": data.get("score"),
                        "regexp": data.get("regexp"),
                        "gibberish": data.get("gibberish"),
                        "disposable": data.get("disposable"),
                        "webmail": data.get("webmail"),
                        "mx_records": data.get("mx_records"),
                        "smtp_server": data.get("smtp_server"),
                        "smtp_check": data.get("smtp_check"),
                        "accept_all": data.get("accept_all"),
                        "block": data.get("block"),
                        "sources": [s.get("uri") for s in data.get("sources", [])],
                    })
                return self.format_result({}, [f"Hunter returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Email verification failed: {str(e)}"])

    async def _email_count(self, domain: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/email-count",
                    params={"domain": domain, "api_key": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    return self.format_result({
                        "domain": domain,
                        "total": data.get("total"),
                        "personal_emails": data.get("personal_emails"),
                        "generic_emails": data.get("generic_emails"),
                        "department_counts": data.get("department", {}),
                        "seniority_counts": data.get("seniority", {}),
                    })
                return self.format_result({}, [f"Hunter returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"Email count failed: {str(e)}"])
