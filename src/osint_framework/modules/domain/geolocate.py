"""IP and domain geolocation module."""

from __future__ import annotations

import socket
from typing import Any

import httpx

from ...core.base import BaseOSINTModule


class GeolocateModule(BaseOSINTModule):
    """Geolocate IPs and domains with ISP, ASN, and proxy detection."""

    def __init__(self, config: Any) -> None:
        super().__init__("domain_geolocate", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        # Resolve domain to IP if needed
        ip = target
        if not self._is_ip(target):
            try:
                ip = socket.gethostbyname(target)
            except socket.gaierror:
                return self.format_result({}, [f"Could not resolve {target}"])

        try:
            # Use ip-api.com (free, no key needed)
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(f"http://ip-api.com/json/{ip}?fields=status,message,continent,continentCode,country,countryCode,region,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
                data = resp.json()

                if data.get("status") == "fail":
                    return self.format_result({}, [data.get("message", "Geolocation failed")])

                result = {
                    "query": target,
                    "resolved_ip": ip,
                    "continent": data.get("continent"),
                    "country": data.get("country"),
                    "country_code": data.get("countryCode"),
                    "region": data.get("regionName"),
                    "city": data.get("city"),
                    "district": data.get("district"),
                    "zip": data.get("zip"),
                    "latitude": data.get("lat"),
                    "longitude": data.get("lon"),
                    "timezone": data.get("timezone"),
                    "currency": data.get("currency"),
                    "isp": data.get("isp"),
                    "organization": data.get("org"),
                    "asn": data.get("as"),
                    "asn_name": data.get("asname"),
                    "reverse_dns": data.get("reverse"),
                    "is_mobile": data.get("mobile", False),
                    "is_proxy": data.get("proxy", False),
                    "is_hosting": data.get("hosting", False),
                    "is_vpn": data.get("proxy", False) and data.get("hosting", False),
                }

                return self.format_result(result)

        except Exception as e:
            return self.format_result({}, [f"Geolocation failed: {str(e)}"])

    def _is_ip(self, target: str) -> bool:
        import re
        return bool(re.match(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$", target))
