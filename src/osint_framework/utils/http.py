"""HTTP utilities with async support, proxy rotation, and retry logic."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
from fake_useragent import UserAgent
from tenacity import retry, stop_after_attempt, wait_exponential

from ..core.config import Config


class HTTPClient:
    """Advanced async HTTP client with built-in OSINT features."""

    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config()
        self.ua = UserAgent()
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            headers = {}
            if self.config.http.user_agent_rotation:
                headers["User-Agent"] = self.ua.random

            self._client = httpx.AsyncClient(
                timeout=self.config.http.request_timeout,
                follow_redirects=True,
                http2=self.config.http.http2,
                headers=headers,
                verify=self.config.http.verify_ssl,
            )
        return self._client

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        client = self._get_client()
        return await client.get(url, **kwargs)

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        client = self._get_client()
        return await client.post(url, **kwargs)

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
