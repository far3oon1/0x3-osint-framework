"""Subdomain discovery via multiple techniques."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp
import dns.resolver
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule
from ...utils.http import HTTPClient


class SubdomainModule(BaseOSINTModule):
    """Discover subdomains via DNS brute force, certificate transparency, and passive DNS."""

    DEFAULT_WORDLIST = [
        "www", "mail", "ftp", "localhost", "admin", "api", "blog", "shop",
        "dev", "test", "staging", "portal", "secure", "vpn", "cdn", "media",
        "static", "assets", "img", "images", "docs", "support", "help",
        "webmail", "remote", "server", "ns1", "ns2", "mx", "smtp", "pop",
        "imap", "cpanel", "webdisk", "whm", "autodiscover", "autoconfig",
        "git", "github", "gitlab", "ci", "jenkins", "build", "deploy",
        "app", "mobile", "ios", "android", "api-v1", "api-v2", "graphql",
        "rest", "ws", "websocket", "socket", "chat", "bot", "ai",
        "analytics", "stats", "metrics", "monitor", "grafana", "prometheus",
        "db", "database", "redis", "mysql", "postgres", "mongo", "elastic",
        "search", "s3", "storage", "backup", "archive", "old", "legacy",
        "beta", "alpha", "demo", "preview", "review", "uat", "prod",
        "production", "live", "edge", "global", "us", "eu", "asia",
        "internal", "intranet", "extranet", "partner", "client", "customer",
        "careers", "jobs", "hr", "team", "staff", "employee", "auth",
        "login", "sso", "oauth", "saml", "idp", "cas", "ldap", "ad",
        "ftp", "sftp", "ssh", "telnet", "rdp", "vnc", "bastion", "jump",
        "proxy", "gateway", "lb", "loadbalancer", "waf", "firewall",
        "dns", "ns", "nameserver", "resolver", "dhcp", "ntp", "snmp",
        "ntp", "time", "clock", "calendar", "meet", "video", "conf",
        "conference", "zoom", "teams", "slack", "discord", "telegram",
        "wiki", "confluence", "notion", "sharepoint", "drive", "dropbox",
        "box", "onedrive", "gdrive", "cloud", "aws", "azure", "gcp",
        "kubernetes", "k8s", "docker", "container", "registry", "harbor",
        "nexus", "artifactory", "maven", "npm", "pypi", "rubygems",
        "cdn", "cloudflare", "fastly", "akamai", "edgecast", "keycdn",
        "status", "health", "ping", "heartbeat", "probe", "check",
        "info", "about", "contact", "legal", "privacy", "terms", "policy",
        "api-docs", "swagger", "openapi", "graphql", "playground", "sandbox",
        "webhook", "callback", "hook", "event", "pubsub", "queue", "kafka",
        "rabbitmq", "mqtt", "grpc", "thrift", "rpc", "service", "microservice",
        "svc", "service", "backend", "frontend", "fe", "be", "bff",
    ]

    def __init__(self, config: Any) -> None:
        super().__init__("domain_subdomains", config)
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 5
        self.resolver.lifetime = 5
        self.http = HTTPClient(config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.validate_target(target):
            return self.format_result({}, ["Invalid domain target"])

        wordlist = kwargs.get("wordlist", self.DEFAULT_WORDLIST)
        max_concurrent = kwargs.get("max_concurrent", 50)

        found = set()
        errors = []

        # 1. DNS Brute Force
        brute_results = await self._brute_force(target, wordlist, max_concurrent)
        found.update(brute_results["found"])
        errors.extend(brute_results["errors"])

        # 2. Certificate Transparency (crt.sh)
        crt_results = await self._crt_sh(target)
        found.update(crt_results)

        # 3. Passive DNS
        passive_results = await self._passive_dns(target)
        found.update(passive_results)

        return self.format_result({
            "domain": target,
            "total_found": len(found),
            "subdomains": sorted(list(found)),
            "sources": {
                "dns_brute_force": len(brute_results["found"]),
                "certificate_transparency": len(crt_results),
                "passive_dns": len(passive_results),
            }
        }, errors)

    async def _brute_force(self, domain: str, wordlist: list[str], max_concurrent: int) -> dict[str, Any]:
        found = set()
        errors = []
        semaphore = asyncio.Semaphore(max_concurrent)

        async def check(subdomain: str):
            async with semaphore:
                full = f"{subdomain}.{domain}"
                try:
                    self.resolver.resolve(full, "A")
                    found.add(full)
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    pass
                except Exception as e:
                    errors.append(f"{full}: {str(e)}")

        await asyncio.gather(*[check(w) for w in wordlist], return_exceptions=True)
        return {"found": found, "errors": errors}

    async def _crt_sh(self, domain: str) -> set[str]:
        found = set()
        try:
            url = f"https://crt.sh/?q=%.{domain}&output=json"
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for entry in data:
                            name = entry.get("name_value", "")
                            for sub in name.split("\n"):
                                sub = sub.strip()
                                if sub.endswith(domain) and sub != domain:
                                    found.add(sub)
        except Exception:
            pass
        return found

    async def _passive_dns(self, domain: str) -> set[str]:
        found = set()
        # Add more passive DNS sources here (SecurityTrails, etc.)
        return found
