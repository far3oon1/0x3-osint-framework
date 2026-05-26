"""Rate limiting for external API calls."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from typing import Any

from .config import Config


class RateLimiter:
    """Token bucket rate limiter per domain."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self._buckets: dict[str, dict[str, Any]] = defaultdict(
            lambda: {"tokens": config.rate_limiting.burst_size, "last_update": time.time()}
        )
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def acquire(self, domain: str) -> None:
        if not self.config.rate_limiting.enabled:
            return

        rate = self.config.rate_limiting.per_domain.get(domain, self.config.rate_limiting.default_rate)
        burst = self.config.rate_limiting.burst_size

        async with self._locks[domain]:
            bucket = self._buckets[domain]
            now = time.time()
            elapsed = now - bucket["last_update"]
            bucket["tokens"] = min(burst, bucket["tokens"] + elapsed * rate)
            bucket["last_update"] = now

            if bucket["tokens"] < 1:
                wait_time = (1 - bucket["tokens"]) / rate
                await asyncio.sleep(wait_time)
                bucket["tokens"] = 0
            else:
                bucket["tokens"] -= 1
