"""HTTP routes for the portal."""

from __future__ import annotations

import json
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from .auth import SESSION_COOKIE, current_user, verify_credentials
from .modules_meta import MODULES_META, coerce_kwargs, grouped_modules


def _redirect_to_login() -> RedirectResponse:
    return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)


def register_portal_routes(app: FastAPI, templates: Jinja2Templates) -> None:
    def render(request: Request, name: str, context: dict[str, Any], **kwargs: Any) -> HTMLResponse:
        """Render a template using the request-first Jinja2Templates signature."""
        return templates.TemplateResponse(request, name, context, **kwargs)

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    async def login_get(request: Request):
        if current_user(request):
            return RedirectResponse(url="/dashboard", status_code=302)
        return render(request, "login.html", {"error": None})

    @app.post("/login", include_in_schema=False)
    async def login_post(
        request: Request,
        username: str = Form(...),
        password: str = Form(...),
    ):
        config = request.app.state.config
        if not verify_credentials(config, username, password):
            return render(request, "login.html", {"error": "Invalid credentials."}, status_code=401)

        serializer = request.app.state.session_serializer
        token = serializer.dumps({"u": username})
        response = RedirectResponse(url="/dashboard", status_code=303)
        response.set_cookie(
            SESSION_COOKIE,
            token,
            httponly=True,
            samesite="lax",
            secure=False,
            max_age=60 * 60 * 12,
        )
        return response

    @app.post("/logout", include_in_schema=False)
    async def logout(_: Request):
        response = RedirectResponse(url="/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE)
        return response

    @app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
    async def dashboard(request: Request):
        user = current_user(request)
        if not user:
            return _redirect_to_login()
        return render(
            request,
            "dashboard.html",
            {"user": user, "groups": grouped_modules(), "active": "dashboard"},
        )

    @app.get("/scan/{module}", response_class=HTMLResponse, include_in_schema=False)
    async def scan_form(module: str, request: Request):
        user = current_user(request)
        if not user:
            return _redirect_to_login()
        if module not in MODULES_META:
            raise HTTPException(status_code=404, detail=f"Unknown module: {module}")
        return render(
            request,
            "scan.html",
            {"user": user, "module": module, "meta": MODULES_META[module], "active": "scan"},
        )

    @app.post("/scan/{module}/run", include_in_schema=False)
    async def scan_run(module: str, request: Request):
        user = current_user(request)
        if not user:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        if module not in MODULES_META:
            return JSONResponse({"error": f"unknown module: {module}"}, status_code=404)

        form = await request.form()
        target = (form.get("target") or "").strip()
        if not target and module != "darkweb_check_tor":
            return JSONResponse({"error": "target is required"}, status_code=400)

        meta = MODULES_META[module]
        kwargs = coerce_kwargs(meta["fields"], dict(form))

        engine = request.app.state.engine
        result = await engine.execute(module, target, **kwargs)
        result_dict = result.to_dict()

        try:
            scan_id = await request.app.state.history.record(user, result_dict)
            result_dict["_history_id"] = scan_id
        except Exception:
            pass

        accept = request.headers.get("accept", "")
        if "text/html" in accept and "application/json" not in accept:
            return render(
                request,
                "partials/result.html",
                {"result": result_dict, "pretty": _pretty(result_dict)},
            )
        return JSONResponse(result_dict)

    @app.get("/history", response_class=HTMLResponse, include_in_schema=False)
    async def history(request: Request):
        user = current_user(request)
        if not user:
            return _redirect_to_login()
        recent = await request.app.state.history.list_recent(limit=100)
        return render(
            request,
            "history.html",
            {"user": user, "scans": recent, "active": "history"},
        )

    @app.get("/history/{scan_id}", response_class=HTMLResponse, include_in_schema=False)
    async def history_detail(scan_id: int, request: Request):
        user = current_user(request)
        if not user:
            return _redirect_to_login()
        record = await request.app.state.history.get(scan_id)
        if not record:
            raise HTTPException(status_code=404, detail="Scan not found")
        return render(
            request,
            "history_detail.html",
            {
                "user": user,
                "scan": record,
                "pretty": _pretty(record["result"]),
                "active": "history",
            },
        )

    @app.post("/history/clear", include_in_schema=False)
    async def history_clear(request: Request):
        user = current_user(request)
        if not user:
            return _redirect_to_login()
        await request.app.state.history.clear()
        return RedirectResponse(url="/history", status_code=303)

    @app.get("/settings", response_class=HTMLResponse, include_in_schema=False)
    async def settings_view(request: Request):
        user = current_user(request)
        if not user:
            return _redirect_to_login()
        config = request.app.state.config
        return render(
            request,
            "settings.html",
            {
                "user": user,
                "config": _public_config(config),
                "integrations": _integration_status(config),
                "active": "settings",
            },
        )


def _pretty(obj: Any) -> str:
    return json.dumps(obj, indent=2, default=str, ensure_ascii=False)


def _public_config(config: Any) -> dict[str, Any]:
    """Subset of config safe to show in the UI (no secrets)."""
    return {
        "name": config.name,
        "version": config.version,
        "max_workers": config.max_workers,
        "timeout": config.timeout,
        "debug": config.debug,
        "tor_enabled": config.tor.enabled,
        "tor_proxy": f"{config.tor.proxy_host}:{config.tor.proxy_port}",
        "cache_enabled": config.cache.enabled,
        "cache_ttl": config.cache.ttl,
        "rate_limiting_enabled": config.rate_limiting.enabled,
    }


def _integration_status(config: Any) -> list[dict[str, Any]]:
    """Whether each external API key is configured (no secret values shown)."""
    keys = [
        ("Shodan", "shodan_api_key"),
        ("VirusTotal", "virustotal_api_key"),
        ("Dehashed", "dehashed_api_key"),
        ("Hunter.io", "hunter_api_key"),
        ("Censys", "censys_api_id"),
        ("GreyNoise", "greynoise_api_key"),
        ("HIBP", "hibp_api_key"),
        ("IntelX", "intelx_api_key"),
    ]
    return [
        {"name": label, "configured": bool(getattr(config, attr, None))}
        for label, attr in keys
    ]
