"""Tor proxy management for anonymous OSINT operations."""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import aiohttp

from .config import Config

# Optional import - framework works without Tor support
try:
    from aiohttp_socks import ProxyConnector
    AIOHTTP_SOCKS_AVAILABLE = True
except ImportError:
    AIOHTTP_SOCKS_AVAILABLE = False
    ProxyConnector = None


class TorManager:
    """Manages Tor SOCKS5 proxy connections with circuit rotation."""

    def __init__(self, config: Config) -> None:
        self.config = config.tor
        self.proxy_url = f"socks5://{config.tor.proxy_host}:{config.tor.proxy_port}"
        self._connector: Any | None = None
        self._session: aiohttp.ClientSession | None = None

        if not AIOHTTP_SOCKS_AVAILABLE:
            raise ImportError(
                "Tor support requires 'aiohttp-socks'. Install with: pip install aiohttp-socks"
            )

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._connector = ProxyConnector.from_url(self.proxy_url)
            self._session = aiohttp.ClientSession(connector=self._connector)
        return self._session

    async def request(self, method: str, url: str, **kwargs: Any) -> aiohttp.ClientResponse:
        session = await self._get_session()
        return await session.request(method, url, **kwargs)

    async def rotate_identity(self) -> bool:
        """Request a new Tor circuit via control port."""
        if not self.config.control_password:
            return False

        try:
            reader, writer = await asyncio.open_connection(
                self.config.proxy_host, self.config.control_port
            )

            writer.write(f'AUTHENTICATE "{self.config.control_password}"\r\n'.encode())
            await writer.drain()

            writer.write(b"SIGNAL NEWNYM\r\n")
            await writer.drain()

            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            return False

    async def check_connection(self) -> dict[str, Any]:
        """Verify Tor is working and return exit node info."""
        try:
            session = await self._get_session()
            async with session.get("https://check.torproject.org/api/ip") as resp:
                data = await resp.json()
                return {
                    "is_tor": data.get("IsTor", False),
                    "ip": data.get("IP", "unknown"),
                    "status": "connected" if data.get("IsTor") else "not_tor",
                }
        except Exception as e:
            return {"is_tor": False, "ip": None, "status": "error", "error": str(e)}

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
