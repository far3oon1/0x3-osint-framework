"""Session-based authentication for the portal.

The portal stores a single signed cookie ("osint_session") containing the
authenticated username. Credentials come from `Config.portal_username` /
`Config.portal_password` (typically set via env vars OSINT_PORTAL_USERNAME /
OSINT_PORTAL_PASSWORD).
"""

from __future__ import annotations

import hmac
from typing import TYPE_CHECKING

from fastapi import HTTPException, Request, status
from itsdangerous import BadSignature, URLSafeSerializer

if TYPE_CHECKING:
    from ..core.config import Config


SESSION_COOKIE = "osint_session"
SESSION_SALT = "0x3-osint-portal-session"


def make_serializer(secret_key: str) -> URLSafeSerializer:
    return URLSafeSerializer(secret_key, salt=SESSION_SALT)


def verify_credentials(config: "Config", username: str, password: str) -> bool:
    """Constant-time credential check against the configured username/password."""
    expected_user = config.portal_username
    expected_pw = config.portal_password
    user_ok = hmac.compare_digest(username.encode("utf-8"), expected_user.encode("utf-8"))
    pw_ok = hmac.compare_digest(password.encode("utf-8"), expected_pw.encode("utf-8"))
    return user_ok and pw_ok


def current_user(request: Request) -> str | None:
    """Return the logged-in username from the session cookie, or None."""
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None

    serializer: URLSafeSerializer = request.app.state.session_serializer
    try:
        data = serializer.loads(token)
    except BadSignature:
        return None

    if isinstance(data, dict):
        return data.get("u")
    return None


def require_user(request: Request) -> str:
    """FastAPI dependency that enforces an authenticated session."""
    user = current_user(request)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"Location": "/login"},
        )
    return user
