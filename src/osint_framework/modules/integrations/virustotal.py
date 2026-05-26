"""VirusTotal integration for reputation and threat intelligence."""

from __future__ import annotations

from typing import Any

import httpx

from ...core.base import BaseOSINTModule
from ...utils.validators import TargetValidator


class VirusTotalModule(BaseOSINTModule):
    """VirusTotal domain/IP reputation, URL scanning, file hash analysis."""

    def __init__(self, config: Any) -> None:
        super().__init__("integrations_virustotal", config)
        self.api_key = config.virustotal_api_key
        self.base_url = "https://www.virustotal.com/api/v3"

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.api_key:
            return self.format_result({}, ["VirusTotal API key not configured"])

        # Auto-detect target type
        target_type = kwargs.get("type", "auto")
        if target_type == "auto":
            if TargetValidator.is_ip(target):
                target_type = "ip"
            elif TargetValidator.is_domain(target):
                target_type = "domain"
            elif len(target) in [32, 40, 64]:  # MD5, SHA1, SHA256 lengths
                target_type = "file"
            else:
                target_type = "url"

        if target_type == "domain":
            return await self._analyze_domain(target)
        elif target_type == "ip":
            return await self._analyze_ip(target)
        elif target_type == "url":
            return await self._analyze_url(target)
        elif target_type == "file":
            return await self._analyze_file(target)
        else:
            return self.format_result({}, [f"Unknown target type: {target_type}"])

    async def _analyze_domain(self, domain: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/domains/{domain}",
                    headers={"x-apikey": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    attrs = data.get("attributes", {})

                    return self.format_result({
                        "domain": domain,
                        "reputation": attrs.get("reputation"),
                        "last_analysis_stats": attrs.get("last_analysis_stats"),
                        "last_analysis_date": attrs.get("last_analysis_date"),
                        "creation_date": attrs.get("creation_date"),
                        "registrar": attrs.get("registrar"),
                        "popularity_ranks": attrs.get("popularity_ranks"),
                        "categories": attrs.get("categories"),
                        "total_votes": attrs.get("total_votes"),
                        "whois": attrs.get("whois"),
                        "subdomains": [r.get("id") for r in data.get("relationships", {}).get("subdomains", {}).get("data", [])],
                        "resolutions": [r.get("id") for r in data.get("relationships", {}).get("resolutions", {}).get("data", [])],
                        "communicating_files": [r.get("id") for r in data.get("relationships", {}).get("communicating_files", {}).get("data", [])],
                    })
                return self.format_result({}, [f"VirusTotal returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"VirusTotal analysis failed: {str(e)}"])

    async def _analyze_ip(self, ip: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/ip_addresses/{ip}",
                    headers={"x-apikey": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    attrs = data.get("attributes", {})

                    return self.format_result({
                        "ip": ip,
                        "reputation": attrs.get("reputation"),
                        "last_analysis_stats": attrs.get("last_analysis_stats"),
                        "country": attrs.get("country"),
                        "as_owner": attrs.get("as_owner"),
                        "asn": attrs.get("asn"),
                        "regional_internet_registry": attrs.get("regional_internet_registry"),
                        "network": attrs.get("network"),
                        "total_votes": attrs.get("total_votes"),
                        "communicating_files": len(data.get("relationships", {}).get("communicating_files", {}).get("data", [])),
                        "downloaded_files": len(data.get("relationships", {}).get("downloaded_files", {}).get("data", [])),
                        "referrer_files": len(data.get("relationships", {}).get("referrer_files", {}).get("data", [])),
                        "urls": len(data.get("relationships", {}).get("urls", {}).get("data", [])),
                    })
                return self.format_result({}, [f"VirusTotal returned HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"VirusTotal IP analysis failed: {str(e)}"])

    async def _analyze_url(self, url: str) -> dict[str, Any]:
        try:
            # First submit URL for scanning
            async with httpx.AsyncClient() as client:
                submit = await client.post(
                    f"{self.base_url}/urls",
                    headers={"x-apikey": self.api_key},
                    data={"url": url},
                    timeout=30,
                )

                if submit.status_code == 200:
                    analysis_id = submit.json().get("data", {}).get("id")
                    # Get analysis results
                    resp = await client.get(
                        f"{self.base_url}/urls/{analysis_id}",
                        headers={"x-apikey": self.api_key},
                        timeout=30,
                    )

                    if resp.status_code == 200:
                        data = resp.json().get("data", {})
                        attrs = data.get("attributes", {})

                        return self.format_result({
                            "url": url,
                            "last_analysis_stats": attrs.get("last_analysis_stats"),
                            "last_analysis_date": attrs.get("last_analysis_date"),
                            "reputation": attrs.get("reputation"),
                            "categories": attrs.get("categories"),
                            "total_votes": attrs.get("total_votes"),
                            "threat_names": attrs.get("threat_names", []),
                            "redirection_chain": attrs.get("redirection_chain", []),
                            "title": attrs.get("title"),
                            "final_url": attrs.get("last_final_url"),
                        })

                return self.format_result({}, [f"URL analysis failed: HTTP {submit.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"URL analysis failed: {str(e)}"])

    async def _analyze_file(self, file_hash: str) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(
                    f"{self.base_url}/files/{file_hash}",
                    headers={"x-apikey": self.api_key},
                    timeout=30,
                )

                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    attrs = data.get("attributes", {})

                    return self.format_result({
                        "hash": file_hash,
                        "type": attrs.get("type_description"),
                        "last_analysis_stats": attrs.get("last_analysis_stats"),
                        "last_analysis_date": attrs.get("last_analysis_date"),
                        "size": attrs.get("size"),
                        "names": attrs.get("names", []),
                        "reputation": attrs.get("reputation"),
                        "magic": attrs.get("magic"),
                        "trid": attrs.get("trid", []),
                        "packers": attrs.get("packers"),
                        "first_submission_date": attrs.get("first_submission_date"),
                        "last_submission_date": attrs.get("last_submission_date"),
                        "times_submitted": attrs.get("times_submitted"),
                        "total_votes": attrs.get("total_votes"),
                        "sha1": attrs.get("sha1"),
                        "sha256": attrs.get("sha256"),
                        "md5": attrs.get("md5"),
                        "ssdeep": attrs.get("ssdeep"),
                        "tlsh": attrs.get("tlsh"),
                    })
                return self.format_result({}, [f"File analysis failed: HTTP {resp.status_code}"])
        except Exception as e:
            return self.format_result({}, [f"File analysis failed: {str(e)}"])
