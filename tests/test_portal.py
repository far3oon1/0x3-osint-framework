"""End-to-end smoke tests for the web portal."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from osint_framework.core.config import Config
from osint_framework.portal.server import create_portal_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    """TestClient bound to a fresh portal app whose lifespan has been entered."""
    monkeypatch.chdir(tmp_path)
    config = Config(
        portal_username="admin",
        portal_password="hunter2",
        portal_secret_key="test-secret-key",
    )
    app = create_portal_app(config)
    with TestClient(app) as test_client:
        yield test_client


def test_root_redirects_to_dashboard(client: TestClient) -> None:
    r = client.get("/", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "/dashboard"


def test_dashboard_requires_login(client: TestClient) -> None:
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "/login"


def test_login_page_renders(client: TestClient) -> None:
    r = client.get("/login")
    assert r.status_code == 200
    assert "Sign in" in r.text


def test_bad_credentials_rejected(client: TestClient) -> None:
    r = client.post(
        "/login",
        data={"username": "admin", "password": "wrong"},
        follow_redirects=False,
    )
    assert r.status_code == 401
    assert "Invalid credentials" in r.text


def test_full_login_then_dashboard(client: TestClient) -> None:
    r = client.post(
        "/login",
        data={"username": "admin", "password": "hunter2"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/dashboard"
    assert "osint_session" in r.cookies

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    # Every module declared in modules_meta should render as a card.
    from osint_framework.portal.modules_meta import MODULES_META
    assert dash.text.count('class="module-card"') == len(MODULES_META)


def test_scan_page_renders_for_each_module(client: TestClient) -> None:
    client.post("/login", data={"username": "admin", "password": "hunter2"})
    for module in ("domain_whois", "email_validate", "username_search"):
        r = client.get(f"/scan/{module}")
        assert r.status_code == 200, f"{module} scan page failed"
        assert "Run scan" in r.text


def test_unknown_module_404s(client: TestClient) -> None:
    client.post("/login", data={"username": "admin", "password": "hunter2"})
    r = client.get("/scan/no_such_module")
    assert r.status_code == 404
