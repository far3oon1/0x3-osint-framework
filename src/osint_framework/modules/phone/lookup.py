"""Phone number OSINT — carrier, location, reputation, and open-source lookups."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import aiohttp

try:
    import phonenumbers
    from phonenumbers import geocoder, carrier, timezone as pn_timezone
    HAS_PHONENUMBERS = True
except ImportError:
    HAS_PHONENUMBERS = False

from ...core.base import BaseOSINTModule


def _clean_phone(number: str) -> str:
    """Normalize phone number — strip spaces, dashes, dots."""
    cleaned = re.sub(r"[\s\-\.\(\)]", "", number)
    if not cleaned.startswith("+"):
        cleaned = "+" + cleaned.lstrip("0")
    return cleaned


class PhoneLookupModule(BaseOSINTModule):
    """Phone number OSINT — carrier, geolocation, reputation, breach checks."""

    def __init__(self, config: Any) -> None:
        super().__init__("phone_lookup", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        number = _clean_phone(target)
        results: dict[str, Any] = {
            "input": target,
            "normalized": number,
            "valid": False,
            "basic_info": {},
            "carrier_info": {},
            "location": {},
            "timezones": [],
            "reputation": {},
            "osint_sources": [],
            "social_hints": [],
        }

        # ── 1. Parse with phonenumbers ──────────────────────────────────────
        if HAS_PHONENUMBERS:
            try:
                parsed = phonenumbers.parse(number, None)
                valid = phonenumbers.is_valid_number(parsed)
                possible = phonenumbers.is_possible_number(parsed)

                results["valid"] = valid
                results["basic_info"] = {
                    "country_code": parsed.country_code,
                    "national_number": str(parsed.national_number),
                    "e164": phonenumbers.format_number(
                        parsed, phonenumbers.PhoneNumberFormat.E164
                    ),
                    "international": phonenumbers.format_number(
                        parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
                    ),
                    "national": phonenumbers.format_number(
                        parsed, phonenumbers.PhoneNumberFormat.NATIONAL
                    ),
                    "is_valid": valid,
                    "is_possible": possible,
                    "number_type": str(
                        phonenumbers.number_type(parsed)
                    ).split(".")[-1],
                }

                # Carrier
                carrier_name = carrier.name_for_number(parsed, "en")
                results["carrier_info"] = {
                    "name": carrier_name or "Unknown",
                    "country": geocoder.country_name_for_number(parsed, "en"),
                    "region": geocoder.description_for_number(parsed, "en"),
                }

                # Location
                results["location"] = {
                    "country": geocoder.country_name_for_number(parsed, "en"),
                    "region": geocoder.description_for_number(parsed, "en"),
                    "country_code": parsed.country_code,
                }

                # Timezones
                results["timezones"] = list(pn_timezone.time_zones_for_number(parsed))

            except Exception as e:
                results["basic_info"]["parse_error"] = str(e)
        else:
            results["basic_info"]["note"] = (
                "Install phonenumbers for full analysis: pip install phonenumbers"
            )
            results["valid"] = bool(re.match(r"^\+\d{7,15}$", number))

        # ── 2. Free API lookups (concurrent) ────────────────────────────────
        tasks = [
            self._numverify_lookup(number),
            self._abstractapi_lookup(number),
            self._reputation_check(number),
            self._social_scan(number),
        ]
        api_results = await asyncio.gather(*tasks, return_exceptions=True)

        numverify, abstract, reputation, social = api_results

        if isinstance(numverify, dict):
            results["carrier_info"].update(numverify)
        if isinstance(abstract, dict):
            results["location"].update(abstract)
        if isinstance(reputation, dict):
            results["reputation"] = reputation
        if isinstance(social, list):
            results["social_hints"] = social

        # ── 3. Build OSINT source URLs ───────────────────────────────────────
        e164 = results["basic_info"].get("e164", number)
        national = results["basic_info"].get("national", number.lstrip("+"))
        digits_only = re.sub(r"\D", "", number)

        results["osint_sources"] = [
            {
                "name": "TrueCaller (web)",
                "url": f"https://www.truecaller.com/search/us/{digits_only}",
                "note": "Requires account for full results",
            },
            {
                "name": "NumLookup",
                "url": f"https://www.numlookupapi.com/phone-lookup/{digits_only}",
                "note": "Free basic lookup",
            },
            {
                "name": "PhoneInfoga search",
                "url": f"https://www.google.com/search?q=%22{e164}%22+OR+%22{national}%22",
                "note": "Google dork for number mentions",
            },
            {
                "name": "Twitter/X search",
                "url": f"https://x.com/search?q=%22{digits_only}%22",
                "note": "Social media mentions",
            },
            {
                "name": "WhoCalledMe",
                "url": f"https://whocalledme.com/PhoneNumber/{digits_only}",
                "note": "Spam/scam reports",
            },
            {
                "name": "800notes",
                "url": f"https://800notes.com/Phone.aspx/{digits_only}",
                "note": "Community reports",
            },
            {
                "name": "HLR Lookup (free)",
                "url": f"https://www.hlrlookup.com/?number={digits_only}",
                "note": "HLR / carrier check",
            },
        ]

        return results

    # ── Private helpers ──────────────────────────────────────────────────────

    async def _numverify_lookup(self, number: str) -> dict:
        """NumVerify free-tier lookup (no key = limited)."""
        try:
            url = f"http://apilayer.net/api/validate?number={number}&format=1"
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=8)
            ) as session:
                async with session.get(url) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        return {
                            "line_type": data.get("line_type", ""),
                            "carrier": data.get("carrier", ""),
                            "country_name": data.get("country_name", ""),
                            "location": data.get("location", ""),
                        }
        except Exception:
            pass
        return {}

    async def _abstractapi_lookup(self, number: str) -> dict:
        """AbstractAPI free phone validation (no key required for basic)."""
        try:
            # Without API key, do a basic Google-indexing check
            url = (
                f"https://phonevalidation.abstractapi.com/v1/"
                f"?api_key=free&phone={number}"
            )
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=8)
            ) as session:
                async with session.get(url) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        return {
                            "country": data.get("country", {}).get("name", ""),
                            "location": data.get("location", ""),
                            "type": data.get("type", ""),
                        }
        except Exception:
            pass
        return {}

    async def _reputation_check(self, number: str) -> dict:
        """Check phone reputation via free lookup APIs."""
        digits = re.sub(r"\D", "", number)
        reputation: dict[str, Any] = {
            "spam_reports": 0,
            "is_spam": False,
            "risk_score": 0,
            "tags": [],
            "sources_checked": [],
        }
        try:
            # Check ipqualityscore (free tier)
            url = f"https://www.ipqualityscore.com/api/json/phone/free/{digits}"
            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=8)
            ) as session:
                async with session.get(url) as r:
                    if r.status == 200:
                        data = await r.json(content_type=None)
                        if data.get("success"):
                            reputation["risk_score"] = data.get("fraud_score", 0)
                            reputation["is_spam"] = data.get("spam", False)
                            reputation["is_valid"] = data.get("valid", False)
                            reputation["line_type"] = data.get("line_type", "")
                            reputation["sources_checked"].append("ipqualityscore")
                            if data.get("spam"):
                                reputation["tags"].append("spam")
                            if data.get("fraud_score", 0) > 75:
                                reputation["tags"].append("high-risk")
        except Exception:
            pass
        return reputation

    async def _social_scan(self, number: str) -> list[dict]:
        """Build social media search links for phone number."""
        digits = re.sub(r"\D", "", number)
        hints = []

        # WhatsApp check (link only — no scraping)
        hints.append({
            "platform": "WhatsApp",
            "url": f"https://wa.me/{digits}",
            "note": "Click to check if number has WhatsApp",
        })

        # Telegram check
        hints.append({
            "platform": "Telegram",
            "url": f"https://t.me/+{digits}",
            "note": "Telegram contact link",
        })

        # Signal check (informational)
        hints.append({
            "platform": "Signal",
            "note": "Use Signal app to check registration",
            "url": None,
        })

        return hints
