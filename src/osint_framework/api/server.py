"""FastAPI server for the 0x3 OSINT Framework REST API."""

from __future__ import annotations

import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import make_asgi_app

from ..core.config import Config
from ..core.engine import OSINTEngine
from ..modules_registry import register_all_modules
from .auth import APIKeyAuth
from .models import HealthResponse
from .routes import register_routes


def create_app(config: Config | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    config = config or Config()
    auth = APIKeyAuth(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.engine = OSINTEngine(config)
        app.state.config = config
        app.state.auth = auth
        register_all_modules(app.state.engine, config)
        try:
            yield
        finally:
            await app.state.engine.close()

    app = FastAPI(
        title="0x3 OSINT Framework API",
        description="Professional-grade OSINT REST API",
        version="1.0.0",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    if config.api.cors.enabled:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=config.api.cors.origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    app.mount("/metrics", make_asgi_app())
    register_routes(app)

    @app.get("/", response_model=dict)
    async def root() -> dict[str, str]:
        return {
            "name": "0x3 OSINT Framework API",
            "version": "1.0.0",
            "docs": "/docs",
            "health": "/health",
        }

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(
            status="healthy",
            version="1.0.0",
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    @app.exception_handler(Exception)
    async def global_exception_handler(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": str(exc), "type": type(exc).__name__},
        )

    return app


app = create_app()
