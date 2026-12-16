"""Public mode: the anonymous, read-only endpoint at /mcp/public."""

from dataclasses import replace

import httpx
import pytest
from starlette.testclient import TestClient

from dspace_mcp.app import create_app
from dspace_mcp.config import Settings
from dspace_mcp.dspace import DSpaceClient

ITEM = "11111111-2222-3333-4444-555555555555"
HIDDEN = "99999999-2222-3333-4444-555555555555"
ACCEPT = {"Accept": "application/json, text/event-stream"}
READ_TOOLS = {"search", "get_item", "browse", "get_full_text"}


def fake_dspace() -> tuple[DSpaceClient, list[httpx.Request]]:
    """DSpace that serves ITEM to anyone and HIDDEN only with a token (401 for Anonymous, as DSpace does)."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path.removeprefix("/server/")
        if path == "api/core/sites":
            return httpx.Response(200, json={"_embedded": {"sites": [{"name": "Repo"}]}})
        if path == "api/discover/search/objects":
            return httpx.Response(200, json={"_embedded": {"searchResult": {
                "_embedded": {"objects": []}, "page": {"totalElements": 0}}}})
        if path == f"api/core/items/{ITEM}":
            return httpx.Response(200, json={"uuid": ITEM, "name": "Public item", "metadata": {}})
        if path == f"api/core/items/{ITEM}/bundles":
            return httpx.Response(200, json={"_embedded": {"bundles": []}})
        if path.startswith(f"api/core/items/{HIDDEN}"):
            if "Authorization" in request.headers:
                return httpx.Response(200, json={"uuid": HIDDEN, "name": "Hidden", "metadata": {}})
            return httpx.Response(401, json={"message": "Authentication is required"})
        return httpx.Response(404)

    return DSpaceClient("http://backend:8080/server", transport=httpx.MockTransport(handler)), seen


def rpc(client: TestClient, method: str, params: dict | None = None, path: str = "/mcp/public",
        headers: dict | None = None) -> httpx.Response:
    return client.post(path, headers={**ACCEPT, **(headers or {})},
                       json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def call_tool(client: TestClient, name: str, arguments: dict) -> dict:
    r = rpc(client, "tools/call", {"name": name, "arguments": arguments})
    assert r.status_code == 200, r.text
    return r.json()["result"]


@pytest.fixture
def public_settings(settings) -> Settings:
    return replace(settings, public=True)


def test_off_by_default(settings):
    assert settings.public is False
    app = create_app(settings, dspace=fake_dspace()[0])
    with TestClient(app, base_url="https://repo.example.org") as client:
        assert rpc(client, "tools/list").status_code == 404
        assert client.get("/healthz").json()["public"] is False


def test_from_env(monkeypatch):
    monkeypatch.setenv("DSPACE_PUBLIC_URL", "https://repo.example.org")
    monkeypatch.setenv("DSPACE_REST_URL", "http://backend:8080/server")
    assert Settings.from_env().public is False
    monkeypatch.setenv("MCP_PUBLIC", "true")
    monkeypatch.setenv("MCP_RATE_PUBLIC", "10/60")
    monkeypatch.setenv("MCP_RATE_PUBLIC_TOTAL", "off")
    s = Settings.from_env()
    assert s.public and s.rate_public == (10, 60) and s.rate_public_total == (0, 1)
    assert s.public_path == "/mcp/public" and s.public_url == "https://repo.example.org/mcp/public"


def test_connects_without_login_and_lists_only_read_tools(public_settings):
    app = create_app(public_settings, dspace=fake_dspace()[0])
    with TestClient(app, base_url="https://repo.example.org") as client:
        r = rpc(client, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "test", "version": "1"}})
        assert r.status_code == 200, r.text
        result = r.json()["result"]
        assert result["serverInfo"]["name"] == "dspace-public"
        assert "anonymous" in result["instructions"] and "https://repo.example.org/mcp" in result["instructions"]
        tools = {t["name"]: t for t in rpc(client, "tools/list").json()["result"]["tools"]}
        assert set(tools) == READ_TOOLS
        assert all(t["annotations"]["readOnlyHint"] for t in tools.values())
        # The logged-in endpoint is unchanged: still OAuth only, with every tool.
        assert rpc(client, "tools/list", path="/mcp").status_code == 401
        assert client.get("/healthz").json()["public"] is True


def test_calls_dspace_without_a_token(public_settings):
    dspace, seen = fake_dspace()
    app = create_app(public_settings, dspace=dspace)
    with TestClient(app, base_url="https://repo.example.org") as client:
        # A token sent by the client is not passed on: the endpoint is anonymous whatever it gets.
        r = rpc(client, "tools/call", {"name": "get_item", "arguments": {"item": ITEM}},
                headers={"Authorization": "Bearer something"})
        assert r.status_code == 200 and not r.json()["result"]["isError"], r.text
        assert call_tool(client, "search", {"query": "x"})["isError"] is False
    dspace_calls = [r for r in seen if "/core/sites" not in r.url.path]
    assert dspace_calls and not any("Authorization" in r.headers for r in dspace_calls)


def test_restricted_item_is_not_public(public_settings):
    app = create_app(public_settings, dspace=fake_dspace()[0])
    with TestClient(app, base_url="https://repo.example.org") as client:
        result = call_tool(client, "get_item", {"item": HIDDEN})
        assert result["isError"]
        text = result["content"][0]["text"]
        assert "Not publicly available" in text and "Reconnect" not in text


def test_write_tools_are_not_callable(public_settings):
    app = create_app(public_settings, dspace=fake_dspace()[0])
    with TestClient(app, base_url="https://repo.example.org") as client:
        for name in ("whoami", "apply_metadata_edit", "prepare_submission", "get_history"):
            result = call_tool(client, name, {})
            assert result["isError"], name


def test_rate_limits(public_settings):
    app = create_app(replace(public_settings, rate_public=(2, 600), rate_public_total=(3, 600)),
                     dspace=fake_dspace()[0])
    a = TestClient(app, base_url="https://repo.example.org", client=("10.0.0.1", 1))
    b = TestClient(app, base_url="https://repo.example.org", client=("10.0.0.2", 1))
    # One lifespan (the MCP session managers run once per app); b shares the running app.
    with a:
        assert rpc(a, "tools/list").status_code == 200
        assert rpc(a, "tools/list").status_code == 200
        r = rpc(a, "tools/list")
        assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
        assert "Too many requests" in r.json()["error"]["message"]
        # Another address has its own limit, but the total is shared.
        assert rpc(b, "tools/list").status_code == 200
        assert rpc(b, "tools/list").status_code == 429
        # The rest of the server is not limited by these.
        assert a.get("/healthz").status_code == 200
