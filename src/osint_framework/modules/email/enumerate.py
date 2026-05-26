"""Email enumeration module for domain-based discovery."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule
from ...utils.http import HTTPClient


class EmailEnumerateModule(BaseOSINTModule):
    """Discover emails for a domain using patterns, Hunter.io, and web scraping."""

    NAME_PATTERNS = [
        "{first}.{last}", "{first}{last}", "{first}_{last}", "{first}-{last}",
        "{f}{last}", "{first}{l}", "{f}{l}", "{f}.{last}", "{first}.{l}",
        "{last}.{first}", "{last}{first}", "{first}", "{last}",
        "{first}{last}1", "{first}{last}2", "{first}{last}3",
        "admin", "info", "support", "sales", "marketing", "contact",
        "help", "service", "team", "office", "hr", "legal", "security",
        "billing", "finance", "tech", "dev", "ops", "noc", "abuse",
        "postmaster", "webmaster", "hostmaster", "root", "manager",
        "ceo", "cto", "cfo", "coo", "founder", "owner", "director",
    ]

    def __init__(self, config: Any) -> None:
        super().__init__("email_enumerate", config)
        self.hunter_key = config.hunter_api_key
        self.http = HTTPClient(config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.validate_target(target):
            return self.format_result({}, ["Invalid domain target"])

        results = {
            "domain": target,
            "emails": [],
            "sources": {},
        }
        errors = []
        found = set()

        # 1. Hunter.io API
        if self.hunter_key:
            hunter_result = await self._hunter_search(target)
            if hunter_result.get("success"):
                for email in hunter_result.get("emails", []):
                    found.add(email.get("value"))
                results["sources"]["hunter.io"] = len(hunter_result.get("emails", []))

        # 2. Pattern-based enumeration
        first_name = kwargs.get("first_name", "")
        last_name = kwargs.get("last_name", "")

        if first_name and last_name:
            patterns = self._generate_patterns(first_name, last_name, target)
            pattern_result = await self._verify_patterns(patterns)
            for email in pattern_result:
                found.add(email)
            results["sources"]["pattern_based"] = len(pattern_result)

        # 3. Web scraping
        pages_to_scrape = kwargs.get("pages", ["/about", "/contact", "/team", "/careers", "/people"])
        scrape_result = await self._scrape_pages(target, pages_to_scrape)
        for email in scrape_result:
            found.add(email)
        results["sources"]["web_scraping"] = len(scrape_result)

        # 4. Common prefixes
        common_emails = [f"{prefix}@{target}" for prefix in [
            "admin", "info", "support", "sales", "contact", "help", "service",
            "team", "office", "hr", "marketing", "billing", "tech", "dev",
        ]]
        prefix_result = await self._verify_patterns(common_emails)
        for email in prefix_result:
            found.add(email)
        results["sources"]["common_prefixes"] = len(prefix_result)

        results["emails"] = sorted(list(found))
        results["total_found"] = len(found)

        return self.format_result(results, errors)

    def _generate_patterns(self, first: str, last: str, domain: str) -> list[str]:
        f = first[0].lower()
        l = last[0].lower()
        first = first.lower()
        last = last.lower()

        emails = []
        for pattern in self.NAME_PATTERNS:
            email = pattern.format(
                first=first, last=last,
                f=f, l=l,
                first_name=first, last_name=last,
            )
            emails.append(f"{email}@{domain}")
        return emails

    async def _verify_patterns(self, emails: list[str]) -> list[str]:
        verified = []
        semaphore = asyncio.Semaphore(20)

        async def check(email: str):
            async with semaphore:
                try:
                    import dns.resolver
                    domain = email.split("@")[1]
                    dns.resolver.resolve(domain, "MX")
                    # Simple check - in production, add SMTP verification
                    verified.append(email)
                except Exception:
                    pass

        await asyncio.gather(*[check(e) for e in emails], return_exceptions=True)
        return verified

    async def _hunter_search(self, domain: str) -> dict[str, Any]:
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"https://api.hunter.io/v2/domain-search?domain={domain}&api_key={self.hunter_key}",
                    timeout=aiohttp.ClientTimeout(total=30)
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        return {
                            "success": True,
                            "emails": data.get("data", {}).get("emails", []),
                        }
                    return {"success": False, "error": f"HTTP {resp.status}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _scrape_pages(self, domain: str, pages: list[str]) -> list[str]:
        from ...utils.helpers import extract_emails
        found = set()

        async with aiohttp.ClientSession() as session:
            for page in pages:
                for protocol in ["https", "http"]:
                    url = f"{protocol}://{domain}{page}"
                    try:
                        async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                            if resp.status == 200:
                                text = await resp.text()
                                emails = extract_emails(text)
                                for email in emails:
                                    if email.endswith(f"@{domain}"):
                                        found.add(email)
                                break
                    except Exception:
                        continue

        return list(found)
