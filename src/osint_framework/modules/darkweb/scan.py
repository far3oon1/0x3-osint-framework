"""Dark web .onion site scanner and crawler."""

from __future__ import annotations

import re
from typing import Any

import aiohttp
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule
from ...utils.helpers import extract_crypto_addresses, extract_emails, extract_pgp_keys


class DarkwebScanModule(BaseOSINTModule):
    """Scan/crawl .onion sites — checks liveness, extracts data, finds crypto addresses and PGP keys."""

    def __init__(self, config: Any) -> None:
        super().__init__("darkweb_scan", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        max_depth = kwargs.get("max_depth", 2)
        max_pages = kwargs.get("max_pages", 50)

        if not target.endswith(".onion"):
            return self.format_result({}, ["Target must be a .onion address"])

        if not self.config.tor.enabled:
            return self.format_result({}, ["Tor must be enabled for dark web scanning"])

        results = {
            "target": target,
            "pages_scanned": 0,
            "pages": [],
            "summary": {
                "total_links": 0,
                "total_forms": 0,
                "total_emails": 0,
                "total_crypto": {"bitcoin": 0, "ethereum": 0, "monero": 0},
                "total_pgp_keys": 0,
            },
        }

        visited = set()
        to_visit = [(target, 0)]

        while to_visit and len(visited) < max_pages:
            url, depth = to_visit.pop(0)

            if url in visited or depth > max_depth:
                continue

            visited.add(url)
            page_result = await self._scan_page(url)

            if page_result:
                results["pages"].append(page_result)
                results["pages_scanned"] += 1

                # Update summary
                results["summary"]["total_links"] += len(page_result.get("links", []))
                results["summary"]["total_forms"] += len(page_result.get("forms", []))
                results["summary"]["total_emails"] += len(page_result.get("emails", []))

                crypto = page_result.get("crypto_addresses", {})
                for coin, addresses in crypto.items():
                    results["summary"]["total_crypto"][coin] += len(addresses)

                results["summary"]["total_pgp_keys"] += len(page_result.get("pgp_keys", []))

                # Add links to queue
                for link in page_result.get("links", []):
                    if link.endswith(".onion") and link not in visited:
                        to_visit.append((link, depth + 1))

        return self.format_result(results)

    async def _scan_page(self, url: str) -> dict[str, Any] | None:
        try:
            from ...core.tor_manager import TorManager
            tor = TorManager(self.config)

            async with tor.request("GET", url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status != 200:
                    return None

                text = await resp.text()
                soup = BeautifulSoup(text, "html.parser")

                # Extract links
                links = []
                for a in soup.find_all("a", href=True):
                    href = a.get("href", "")
                    if href.startswith("http"):
                        links.append(href)
                    elif href.startswith("/"):
                        links.append(url.rstrip("/") + href)

                # Extract forms
                forms = []
                for form in soup.find_all("form"):
                    forms.append({
                        "action": form.get("action", ""),
                        "method": form.get("method", "GET"),
                        "inputs": [inp.get("name", "") for inp in form.find_all("input")],
                    })

                # Extract server headers
                headers = dict(resp.headers)

                # Extract emails, crypto, PGP
                emails = extract_emails(text)
                crypto = extract_crypto_addresses(text)
                pgp_keys = extract_pgp_keys(text)

                return {
                    "url": url,
                    "title": soup.title.get_text(strip=True) if soup.title else "No title",
                    "status_code": resp.status,
                    "server_headers": headers,
                    "links": list(set(links)),
                    "forms": forms,
                    "emails": emails,
                    "crypto_addresses": crypto,
                    "pgp_keys": pgp_keys,
                    "size": len(text),
                }
        except Exception:
            return None
