"""0x3 OSINT Framework - Core Engine.

The execution engine that orchestrates all OSINT modules with async concurrency,
caching, rate limiting, and Tor support.
"""

from __future__ import annotations

import asyncio
import inspect
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine, TypeVar

import structlog
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn

from .cache import CacheManager
from .config import Config
from .output import OutputManager
from .rate_limiter import RateLimiter
try:
    from .tor_manager import TorManager
except ImportError:
    TorManager = None

logger = structlog.get_logger()
T = TypeVar("T")


@dataclass
class OSINTResult:
    """Standard result container for all OSINT operations."""

    module: str
    target: str
    status: str = "pending"  # pending, running, success, error, partial
    data: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    execution_time: float = 0.0
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "target": self.target,
            "status": self.status,
            "data": self.data,
            "errors": self.errors,
            "metadata": self.metadata,
            "execution_time": self.execution_time,
            "timestamp": self.timestamp,
        }


class OSINTEngine:
    """Central execution engine for all OSINT operations."""

    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config()
        self.cache = CacheManager(self.config)
        self.rate_limiter = RateLimiter(self.config)
        self.tor = TorManager(self.config) if self.config.tor.enabled and TorManager else None
        self.output = OutputManager(self.config)
        self.console = Console()
        self._modules: dict[str, Any] = {}
        self._semaphore = asyncio.Semaphore(self.config.max_workers)
        self._executor = ThreadPoolExecutor(max_workers=self.config.max_workers)

        logger.info("engine_initialized", version=self.config.version)

    def register_module(self, name: str, module: Any) -> None:
        """Register an OSINT module for execution."""
        self._modules[name] = module
        logger.info("module_registered", name=name)

    async def execute(
        self,
        module_name: str,
        target: str,
        **kwargs: Any,
    ) -> OSINTResult:
        """Execute a single OSINT module against a target."""

        if module_name not in self._modules:
            return OSINTResult(
                module=module_name,
                target=target,
                status="error",
                errors=[f"Module '{module_name}' not found"],
            )

        module = self._modules[module_name]
        result = OSINTResult(module=module_name, target=target, status="running")
        start_time = time.time()

        try:
            async with self._semaphore:
                # Check cache first
                cache_key = f"{module_name}:{target}:{hash(str(kwargs))}"
                cached = await self.cache.get(cache_key)
                if cached:
                    result.status = "success"
                    result.data = cached
                    result.metadata["cached"] = True
                    return result

                # Execute module
                if inspect.iscoroutinefunction(module.run):
                    data = await module.run(target, **kwargs)
                else:
                    loop = asyncio.get_event_loop()
                    data = await loop.run_in_executor(
                        self._executor, module.run, target, **kwargs
                    )

                # Cache result
                await self.cache.set(cache_key, data, ttl=self.config.cache.ttl)

                result.status = "success"
                result.data = data
                result.metadata["cached"] = False

        except Exception as e:
            result.status = "error"
            result.errors.append(str(e))
            logger.error(
                "module_execution_failed",
                module=module_name,
                target=target,
                error=str(e),
            )

        finally:
            result.execution_time = time.time() - start_time

        return result

    async def execute_batch(
        self,
        tasks: list[tuple[str, str, dict[str, Any]]],
        progress: bool = True,
    ) -> list[OSINTResult]:
        """Execute multiple OSINT tasks concurrently."""

        results: list[OSINTResult] = []

        if progress:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console,
            ) as progress_bar:
                task_id = progress_bar.add_task(
                    f"Running {len(tasks)} OSINT tasks...", total=len(tasks)
                )

                async def run_with_progress(module, target, kwargs):
                    result = await self.execute(module, target, **kwargs)
                    progress_bar.advance(task_id)
                    return result

                coros = [
                    run_with_progress(m, t, k) for m, t, k in tasks
                ]
                results = await asyncio.gather(*coros, return_exceptions=True)

                # Convert exceptions to error results
                for i, r in enumerate(results):
                    if isinstance(r, Exception):
                        results[i] = OSINTResult(
                            module=tasks[i][0],
                            target=tasks[i][1],
                            status="error",
                            errors=[str(r)],
                        )
        else:
            coros = [
                self.execute(m, t, **k) for m, t, k in tasks
            ]
            results = await asyncio.gather(*coros, return_exceptions=True)

            for i, r in enumerate(results):
                if isinstance(r, Exception):
                    results[i] = OSINTResult(
                        module=tasks[i][0],
                        target=tasks[i][1],
                        status="error",
                        errors=[str(r)],
                    )

        return results

    async def chain(
        self,
        pipeline: list[tuple[str, str, dict[str, Any]]],
        data_pass_through: bool = True,
    ) -> list[OSINTResult]:
        """Execute a chain of modules where output feeds into next input."""

        results: list[OSINTResult] = []
        previous_data: dict[str, Any] = {}

        for module_name, target_template, kwargs in pipeline:
            # Template substitution from previous results
            target = target_template.format(**previous_data)

            if data_pass_through:
                kwargs = {**kwargs, **previous_data}

            result = await self.execute(module_name, target, **kwargs)
            results.append(result)

            if result.status == "success":
                previous_data.update(result.data)
            else:
                logger.warning(
                    "chain_broken",
                    module=module_name,
                    target=target,
                    error=result.errors,
                )
                break

        return results

    def get_available_modules(self) -> dict[str, str]:
        """Return all registered modules with descriptions."""
        return {
            name: getattr(module, "__doc__", "No description")
            for name, module in self._modules.items()
        }

    async def close(self) -> None:
        """Clean up resources."""
        self._executor.shutdown(wait=True)
        await self.cache.close()
        if self.tor:
            await self.tor.close()
        logger.info("engine_shutdown")
