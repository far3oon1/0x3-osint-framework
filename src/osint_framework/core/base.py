"""Base classes for all OSINT modules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import structlog

logger = structlog.get_logger()


class BaseOSINTModule(ABC):
    """Abstract base class for all OSINT modules."""

    def __init__(self, name: str, config: Any) -> None:
        self.name = name
        self.config = config
        self.logger = logger.bind(module=name)

    @abstractmethod
    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        """Execute the OSINT module against a target.

        Args:
            target: The target to investigate (domain, email, username, etc.)
            **kwargs: Additional module-specific parameters

        Returns:
            Dictionary containing investigation results
        """
        raise NotImplementedError

    def validate_target(self, target: str) -> bool:
        """Validate that the target is properly formatted."""
        return bool(target and len(target) > 0)

    def format_result(self, data: dict[str, Any], errors: list[str] | None = None) -> dict[str, Any]:
        """Standardize result format."""
        return {
            "module": self.name,
            "data": data,
            "errors": errors or [],
            "success": not errors,
        }
