"""WHOIS domain intelligence module."""

from __future__ import annotations

from typing import Any

import whois
from dateutil import parser as date_parser

from ...core.base import BaseOSINTModule


class WhoisModule(BaseOSINTModule):
    """Extract comprehensive WHOIS registration data for domains."""

    def __init__(self, config: Any) -> None:
        super().__init__("domain_whois", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.validate_target(target):
            return self.format_result({}, ["Invalid domain target"])

        try:
            w = whois.whois(target)

            data = {
                "domain": target,
                "registrar": w.registrar,
                "creation_date": self._format_date(w.creation_date),
                "expiration_date": self._format_date(w.expiration_date),
                "updated_date": self._format_date(w.updated_date),
                "name_servers": self._to_list(w.name_servers),
                "status": self._to_list(w.status),
                "dnssec": w.dnssec,
                "registrant": {
                    "name": getattr(w, "name", None),
                    "organization": getattr(w, "org", None),
                    "country": getattr(w, "country", None),
                    "state": getattr(w, "state", None),
                    "city": getattr(w, "city", None),
                    "email": getattr(w, "emails", None),
                },
                "admin": {
                    "name": getattr(w, "admin_name", None),
                    "organization": getattr(w, "admin_org", None),
                    "email": getattr(w, "admin_email", None),
                },
                "tech": {
                    "name": getattr(w, "tech_name", None),
                    "organization": getattr(w, "tech_org", None),
                    "email": getattr(w, "tech_email", None),
                },
                "raw": str(w),
            }

            # Calculate days until expiration
            if w.expiration_date:
                from datetime import datetime
                if isinstance(w.expiration_date, list):
                    exp = w.expiration_date[0]
                else:
                    exp = w.expiration_date
                days_left = (exp - datetime.now()).days
                data["days_until_expiration"] = days_left

            return self.format_result(data)

        except Exception as e:
            return self.format_result({}, [f"WHOIS lookup failed: {str(e)}"])

    def _format_date(self, date: Any) -> str | None:
        if date is None:
            return None
        if isinstance(date, list):
            date = date[0]
        return date.strftime("%Y-%m-%d %H:%M:%S UTC") if hasattr(date, "strftime") else str(date)

    def _to_list(self, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, list):
            return [str(v) for v in value]
        return [str(value)]
