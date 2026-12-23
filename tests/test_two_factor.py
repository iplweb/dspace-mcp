# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""The login form's second step and users logged in to dspace-plain-frontend, against a fake DSpace."""

import base64
import json
import re
import time
from dataclasses import replace
from urllib.parse import parse_qs

import httpx
import pytest
from starlette.testclient import TestClient

from dspace_mcp.app import create_app
from dspace_mcp.dspace import parse_two_factor

from .conftest import make_jwt

TOKEN = make_jwt(time.time() + 1800)
KEY = {"challenge": "AAAA", "rpId": "repo.example.org", "allowCredentials": [{"type": "public-key", "id": "BBBB"}]}
PLAIN = "http://plain:4000/_iplweb/session-info/token"
SESSION = "s" * 43


class Fake:
    def __init__(self):
        self.step = {"ticket": "T-1", "methods": ["totp", "key", "recovery"], "publicKey": KEY}
        self.logins: list[dict[str, str]] = []
        self.plain: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "plain":
            self.plain.append(request)
            known = request.headers.get("cookie") == f"plain_session={SESSION}"
            return httpx.Response(200, json={"authenticated": True, "token": TOKEN} if known else {"authenticated": False})
        if request.url.path.endswith("/authn/status"):
            body = {"authenticated": False}
            if request.headers.get("authorization") == f"Bearer {TOKEN}":
                body = {"authenticated": True, "_embedded": {"eperson": {"uuid": "u", "email": "ann@example.org", "name": "Ann"}}}
            return httpx.Response(200, json=body, headers={"DSPACE-XSRF-TOKEN": "x"})
        if request.url.path.endswith("/authn/login"):
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            self.logins.append(form)
            if form.get("twoFactorCode") == "123456" or form.get("twoFactorAssertion") == '{"id":"BBBB"}' \
                    or "authorization" in request.headers:
                return httpx.Response(200, headers={"Authorization": f"Bearer {TOKEN}"})
            step = self.step
            if form.get("twoFactorTicket") == "old":
                step = {"error": "expired"}
            elif "twoFactorTicket" in form:
                step = {**self.step, "error": "invalid"}
            elif form.get("password") != "right":
                return httpx.Response(401)
            header = base64.urlsafe_b64encode(json.dumps(step).encode()).decode().rstrip("=")
            return httpx.Response(401, headers={"X-DSpace-Two-Factor": header})
        return httpx.Response(404)


@pytest.fixture
def fake(monkeypatch):
    fake = Fake()
    real = httpx.AsyncClient.__init__

    def init(self, *args, **kwargs):
        real(self, *args, **{**kwargs, "transport": httpx.MockTransport(fake)})

    monkeypatch.setattr(httpx.AsyncClient, "__init__", init)
    return fake


def start(app):
    store = app.state.store
    store.save_client("c1", {"client_id": "c1", "client_name": "C", "redirect_uris": ["http://localhost/cb"]})
    return store.create_pending("c1", {"redirect_uri": "http://localhost/cb", "scopes": None, "state": "s",
                                       "code_challenge": "c", "redirect_uri_provided_explicitly": True})


def hidden(html: str) -> dict[str, str]:
    return dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', html))


def password(client, pid):
    fields = hidden(client.get(f"/mcp/consent?req={pid}&lang=en").text)
    return client.post("/mcp/login", data={**fields, "email": "ann@example.org", "password": "right"})


def test_header():
    assert parse_two_factor(None) is None
    assert parse_two_factor("!!") is None
    assert parse_two_factor(base64.urlsafe_b64encode(b'{"ticket":"a"}').decode().rstrip("=")) == {"ticket": "a"}


def test_code(settings, fake):
    app = create_app(settings)
    with TestClient(app, base_url="https://repo.example.org", follow_redirects=False) as client:
        page = password(client, start(app))
        assert page.status_code == 200 and "Second login step" in page.text
        assert "right" not in hidden(page.text).values() and hidden(page.text)["ticket"] == "T-1"
        assert "script-src 'self'" in page.headers["content-security-policy"]
        assert 'data-public-key="{&quot;challenge&quot;' in page.text
        wrong = client.post("/mcp/login/second-step", data={**hidden(page.text), "code": "1"})
        assert wrong.status_code == 401 and "was not accepted" in wrong.text
        # without the page's own token nothing is asked from DSpace
        before = len(fake.logins)
        assert client.post("/mcp/login/second-step", data={**hidden(page.text), "csrf": "x", "code": "123456"}).status_code == 400
        assert len(fake.logins) == before
        done = client.post("/mcp/login/second-step", data={**hidden(wrong.text), "code": " 123456 "})
        assert done.status_code == 303
        assert fake.logins[-1] == {"twoFactorTicket": "T-1", "twoFactorCode": "123456"}
        assert "ann@example.org" in client.get(done.headers["location"]).text


def test_security_key_and_expired_ticket(settings, fake):
    app = create_app(settings)
    with TestClient(app, base_url="https://repo.example.org", follow_redirects=False) as client:
        fields = hidden(password(client, start(app)).text)
        expired = client.post("/mcp/login/second-step", data={**fields, "ticket": "old", "code": "1"})
        assert "took too long" in expired.text and 'name="password"' in expired.text
        assert client.post("/mcp/login/second-step", data={**fields, "assertion": '{"id":"BBBB"}'}).status_code == 303
        assert "twoFactorCode" not in fake.logins[-1]
        script = client.get("/mcp/two-factor.js")
        assert script.headers["content-type"].startswith("text/javascript") and "navigator.credentials.get" in script.text


def test_no_key_on_another_host(settings, fake):
    """A security key belongs to the UI's address: elsewhere only codes are offered."""
    app = create_app(replace(settings, mcp_public_url="https://mcp.example.org/mcp"))
    with TestClient(app, base_url="https://mcp.example.org", follow_redirects=False) as client:
        page = password(client, start(app))
        assert 'name="code"' in page.text and "data-public-key" not in page.text
        assert "script-src" not in page.headers["content-security-policy"]


def test_second_step_rate_limit(settings, fake):
    app = create_app(replace(settings, login_max_failures_ip=2))
    with TestClient(app, base_url="https://repo.example.org", follow_redirects=False) as client:
        fields = hidden(password(client, start(app)).text)
        answers = [client.post("/mcp/login/second-step", data={**fields, "code": "1"}).status_code for _ in range(4)]
        assert answers[0] == 401 and answers[-1] == 429


def test_second_step_clears_wrong_passwords(settings, fake):
    app = create_app(replace(settings, login_max_failures_email=2))
    with TestClient(app, base_url="https://repo.example.org", follow_redirects=False) as client:
        for _ in range(3):  # one wrong password before each login: never two in a row
            pid = start(app)
            fields = hidden(client.get(f"/mcp/consent?req={pid}").text)
            wrong = client.post("/mcp/login", data={**fields, "email": "Ann@example.org", "password": "wrong"})
            assert wrong.status_code != 429
            step = password(client, pid)
            assert "Second login step" in step.text
            done = client.post("/mcp/login/second-step", data={**hidden(step.text), "code": "123456"})
            assert done.status_code == 303


def test_plain_login(settings, fake):
    app = create_app(replace(settings, plain_session_token_url=PLAIN))
    with TestClient(app, base_url="https://repo.example.org", follow_redirects=False) as client:
        pid = start(app)
        assert 'name="password"' in client.get(f"/mcp/consent?req={pid}").text
        assert not fake.plain  # nobody to ask about
        client.cookies.set("plain_session", "z" * 43)
        assert 'name="password"' in client.get(f"/mcp/consent?req={pid}").text
        client.cookies.set("plain_session", "a; b=c")
        client.get(f"/mcp/consent?req={pid}")
        assert len(fake.plain) == 1  # not what plain makes: not sent on
        client.cookies.set("plain_session", SESSION)
        client.cookies.set("other", "private")
        page = client.get(f"/mcp/consent?req={pid}")
        assert "ann@example.org" in page.text and TOKEN not in page.text
        assert fake.plain[-1].headers["cookie"] == f"plain_session={SESSION}"
        assert fake.plain[-1].headers["x-session-token"] == "1"
        done = client.post("/mcp/consent", data={**hidden(page.text), "action": "allow"})
        assert done.status_code == 303 and "code=" in done.headers["location"]


def test_plain_not_asked_by_default(settings, fake):
    app = create_app(settings)
    with TestClient(app, base_url="https://repo.example.org") as client:
        client.cookies.set("plain_session", SESSION)
        assert 'name="password"' in client.get(f"/mcp/consent?req={start(app)}").text
        assert not fake.plain
