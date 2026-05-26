"""API route definitions for all OSINT endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from ..core.config import Config
from ..core.engine import OSINTEngine
from .auth import APIKeyAuth
from .models import (
    BatchRequest,
    DomainRequest,
    EmailRequest,
    ModuleListResponse,
    OSINTRequest,
    OSINTResponse,
    UsernameRequest,
)


def register_routes(app: Any) -> None:
    """Register all API routes."""
    router = APIRouter(prefix="/api/v1")

    def get_engine() -> OSINTEngine:
        return app.state.engine

    def get_config() -> Config:
        return app.state.config

    def get_auth() -> APIKeyAuth:
        return app.state.auth

    # Domain Intelligence
    @router.post("/domain/whois", response_model=OSINTResponse)
    async def domain_whois(request: DomainRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("domain_whois", request.target)
        return OSINTResponse(**result.to_dict())

    @router.post("/domain/dns", response_model=OSINTResponse)
    async def domain_dns(request: DomainRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("domain_dns", request.target)
        return OSINTResponse(**result.to_dict())

    @router.post("/domain/subdomains", response_model=OSINTResponse)
    async def domain_subdomains(request: DomainRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("domain_subdomains", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/domain/ssl", response_model=OSINTResponse)
    async def domain_ssl(request: DomainRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("domain_ssl", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/domain/geolocate", response_model=OSINTResponse)
    async def domain_geolocate(request: DomainRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("domain_geolocate", request.target)
        return OSINTResponse(**result.to_dict())

    # Email OSINT
    @router.post("/email/validate", response_model=OSINTResponse)
    async def email_validate(request: EmailRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("email_validate", request.target, verify_smtp=request.verify_smtp)
        return OSINTResponse(**result.to_dict())

    @router.post("/email/breach", response_model=OSINTResponse)
    async def email_breach(request: EmailRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("email_breach", request.target)
        return OSINTResponse(**result.to_dict())

    @router.post("/email/enumerate", response_model=OSINTResponse)
    async def email_enumerate(request: EmailRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("email_enumerate", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    # Username
    @router.post("/username/search", response_model=OSINTResponse)
    async def username_search(request: UsernameRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("username_search", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    # Social Media
    @router.post("/social/profile", response_model=OSINTResponse)
    async def social_profile(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("social_profile", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    # Credentials
    @router.post("/creds/breach", response_model=OSINTResponse)
    async def creds_breach(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("creds_breach", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/creds/pastes", response_model=OSINTResponse)
    async def creds_pastes(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("creds_pastes", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    # Dark Web
    @router.post("/darkweb/search", response_model=OSINTResponse)
    async def darkweb_search(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("darkweb_search", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/darkweb/scan", response_model=OSINTResponse)
    async def darkweb_scan(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("darkweb_scan", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.get("/darkweb/check-tor", response_model=OSINTResponse)
    async def darkweb_check_tor(engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("darkweb_check_tor", "")
        return OSINTResponse(**result.to_dict())

    # Telegram
    @router.post("/telegram/search", response_model=OSINTResponse)
    async def telegram_search(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("telegram_search", request.target)
        return OSINTResponse(**result.to_dict())

    @router.post("/telegram/monitor", response_model=OSINTResponse)
    async def telegram_monitor(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("telegram_monitor", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/telegram/profile", response_model=OSINTResponse)
    async def telegram_profile(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("telegram_profile", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    # Integrations
    @router.post("/integrations/shodan", response_model=OSINTResponse)
    async def integrations_shodan(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("integrations_shodan", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/integrations/virustotal", response_model=OSINTResponse)
    async def integrations_virustotal(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("integrations_virustotal", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/integrations/dehashed", response_model=OSINTResponse)
    async def integrations_dehashed(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("integrations_dehashed", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/integrations/hunter", response_model=OSINTResponse)
    async def integrations_hunter(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("integrations_hunter", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/integrations/censys", response_model=OSINTResponse)
    async def integrations_censys(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("integrations_censys", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    @router.post("/integrations/greynoise", response_model=OSINTResponse)
    async def integrations_greynoise(request: OSINTRequest, engine: OSINTEngine = Depends(get_engine)):
        result = await engine.execute("integrations_greynoise", request.target, **request.kwargs)
        return OSINTResponse(**result.to_dict())

    # Batch operations
    @router.post("/batch", response_model=list[OSINTResponse])
    async def batch_run(request: BatchRequest, engine: OSINTEngine = Depends(get_engine)):
        tasks = [(t.module, t.target, t.kwargs) for t in request.tasks]
        results = await engine.execute_batch(tasks, progress=False)
        return [OSINTResponse(**r.to_dict()) for r in results]

    # Module listing
    @router.get("/modules", response_model=ModuleListResponse)
    async def list_modules(engine: OSINTEngine = Depends(get_engine)):
        modules = engine.get_available_modules()
        return ModuleListResponse(modules=modules, total=len(modules))

    app.include_router(router)
