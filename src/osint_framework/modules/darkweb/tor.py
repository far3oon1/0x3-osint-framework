"""Tor connectivity verification module."""

from __future__ import annotations

from typing import Any

from ...core.base import BaseOSINTModule
from ...core.tor_manager import TorManager


class DarkwebTorModule(BaseOSINTModule):
    """Verify Tor connectivity — confirms SOCKS5 proxy is working and shows exit node info."""

    def __init__(self, config: Any) -> None:
        super().__init__("darkweb_check_tor", config)

    async def run(self, target: str = "", **kwargs: Any) -> dict[str, Any]:
        if not self.config.tor.enabled:
            return self.format_result({
                "tor_enabled": False,
                "proxy_configured": False,
                "proxy_host": self.config.tor.proxy_host,
                "proxy_port": self.config.tor.proxy_port,
            }, ["Tor is not enabled in configuration"])

        tor = TorManager(self.config)

        try:
            check = await tor.check_connection()

            result = {
                "tor_enabled": True,
                "proxy_configured": True,
                "proxy_host": self.config.tor.proxy_host,
                "proxy_port": self.config.tor.proxy_port,
                "is_tor": check.get("is_tor", False),
                "exit_node_ip": check.get("ip", "unknown"),
                "status": check.get("status", "unknown"),
            }

            if check.get("error"):
                result["error"] = check["error"]

            return self.format_result(result)
        except Exception as e:
            return self.format_result({
                "tor_enabled": True,
                "proxy_configured": True,
                "status": "error",
            }, [f"Tor check failed: {str(e)}"])
        finally:
            await tor.close()
