"""Portal FastAPI app — login, dashboard, scan runner, history."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ..core.config import Config
from ..core.engine import OSINTEngine
from ..modules_registry import register_all_modules
from .auth import make_serializer
from .history import HistoryStore
from .routes import register_portal_routes

PORTAL_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = PORTAL_DIR / "templates"
STATIC_DIR = PORTAL_DIR / "static"


def create_portal_app(config: Config | None = None) -> FastAPI:
    config = config or _load_config()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.config = config
        app.state.engine = OSINTEngine(config)
        register_all_modules(app.state.engine, config)
        app.state.history = HistoryStore()
        app.state.session_serializer = make_serializer(config.portal_secret_key)
        try:
            yield
        finally:
            await app.state.engine.close()

    app = FastAPI(
        title="0x3 OSINT Portal",
        description="Browser-based dashboard for the 0x3 OSINT Framework.",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
    )

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    register_portal_routes(app, templates)

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse(url="/dashboard", status_code=302)

    @app.get("/health", include_in_schema=False)
    async def health() -> dict[str, str]:
        return {"status": "healthy", "version": "1.0.0"}

    return app


def _load_config() -> Config:
    """Load config from the usual locations + env vars."""
    for path in (Path.home() / ".0x3" / "config.yaml", Path("config/default.yaml")):
        if path.exists():
            return Config.from_yaml(path)
    return Config()


app = create_portal_app()


def run() -> None:
    """Console-script entry point: `0x3-osint-portal`."""
    import uvicorn
    cfg = _load_config()
    uvicorn.run(
        "osint_framework.portal.server:app",
        host="0.0.0.0",
        port=8000,
        reload=cfg.debug,
        log_level="info" if not cfg.debug else "debug",
    )
