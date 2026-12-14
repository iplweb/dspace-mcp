import logging
from dataclasses import replace

import httpx
import pytest
from starlette.testclient import TestClient

from dspace_mcp.app import create_app
from dspace_mcp.dspace import DSpaceClient
from dspace_mcp.site import FALLBACK_TITLE, SiteTitle, pick_title

from .conftest import make_jwt

NAME = "Repozytorium Akademii Pożarniczej"


def sites(site: dict) -> dict:
    return {"_embedded": {"sites": [site]}}


def dspace_with(answer) -> tuple[DSpaceClient, list[httpx.Request]]:
    """A DSpace client whose /api/core/sites returns `answer` (a dict, or an httpx.Response)."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/server/api/core/sites":
            return answer if isinstance(answer, httpx.Response) else httpx.Response(200, json=answer)
        return httpx.Response(404)

    return DSpaceClient("http://dspace/server", transport=httpx.MockTransport(handler)), seen


def title(value: str, language: str | None) -> dict:
    return {"value": value, "language": language, "authority": None, "confidence": -1, "place": 0}


@pytest.mark.parametrize(
    "site,lang,expected",
    [
        ({"name": NAME, "metadata": {}}, "pl", NAME),
        ({"name": NAME}, "en", NAME),
        ({"name": "x", "metadata": {"dc.title": [title("Repozytorium", "pl"), title("Repository", "en")]}},
         "en", "Repository"),
        ({"name": "x", "metadata": {"dc.title": [title("Repozytorium", "pl_PL"), title("Repository", "en")]}},
         "pl", "Repozytorium"),
        # No title in the page language: the one without a language, then dspace.name.
        ({"name": "x", "metadata": {"dc.title": [title("Repository", "en"), title("Neutral", None)]}}, "pl", "Neutral"),
        ({"name": "Name", "metadata": {"dc.title": [title("Repository", "en")]}}, "pl", "Name"),
        ({"name": "", "metadata": {"dc.title": [title("Repository", "en")]}}, "pl", "Repository"),
        ({"name": "  ", "metadata": {"dc.title": [title(" ", "pl")]}}, "pl", None),
    ],
)
def test_pick_title(site, lang, expected):
    assert pick_title(site, lang) == expected


async def test_refresh_reads_the_site_anonymously():
    dspace, seen = dspace_with(sites({"name": NAME, "metadata": {}}))
    site = SiteTitle(dspace, None, "pl")
    changes = []
    site.on_change = changes.append
    assert site.get() == FALLBACK_TITLE
    assert await site.refresh()
    assert site.get() == site.get("en") == NAME
    assert changes == [NAME]
    assert "authorization" not in seen[0].headers
    await site.refresh()
    assert changes == [NAME]  # unchanged: no second notification
    await dspace.aclose()


@pytest.mark.parametrize("answer", [httpx.Response(500), httpx.Response(200, text="<html>"), {"_embedded": {}}, []])
async def test_refresh_failure_keeps_fallback(answer, caplog):
    dspace, _ = dspace_with(answer)
    site = SiteTitle(dspace, None, "en")
    with caplog.at_level(logging.WARNING, logger="dspace_mcp.site"):
        assert not await site.refresh()
    assert site.get() == FALLBACK_TITLE
    assert "showing 'DSpace repository'" in caplog.text
    await dspace.aclose()


async def test_unreachable_dspace(caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    dspace = DSpaceClient("http://dspace/server", transport=httpx.MockTransport(handler))
    site = SiteTitle(dspace, None, "en")
    with caplog.at_level(logging.WARNING, logger="dspace_mcp.site"):
        assert not await site.refresh()
    assert site.get() == FALLBACK_TITLE and "ConnectError" in caplog.text
    await dspace.aclose()


async def test_configured_title_wins():
    dspace, seen = dspace_with(sites({"name": NAME}))
    site = SiteTitle(dspace, " My repository ", "pl")
    await site.run_forever()  # returns at once: nothing to fetch
    assert site.get() == site.get("en") == "My repository" and not seen
    await dspace.aclose()


def _initialize(client: TestClient, app) -> dict:
    store = app.state.store
    store.save_client("c1", {"client_id": "c1", "client_name": "Test", "redirect_uris": ["http://localhost/cb"]})
    gid = store.create_grant("c1", {"uuid": "u1", "email": "a@b.c", "name": "A"}, make_jwt(2e9), 2e9)
    token, _ = store.issue("access", gid, "c1", ["dspace.read"], "https://repo.example.org/mcp", 3600)
    r = client.post("/mcp", headers={"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                     "clientInfo": {"name": "test", "version": "1"}}})
    assert r.status_code == 200, r.text
    return r.json()["result"]["serverInfo"]


def test_app_shows_the_repository_name(settings):
    dspace, _ = dspace_with(sites({"name": "x", "metadata": {
        "dc.title": [title(NAME, "pl"), title("Fire Academy Repository", "en")]}}))
    app = create_app(replace(settings, default_language="pl"), dspace=dspace)
    with TestClient(app, base_url="https://repo.example.org") as client:
        client.portal.call(app.state.site.refresh)
        prm = client.get("/.well-known/oauth-protected-resource/mcp").json()
        assert prm["resource_name"] == NAME
        assert prm["scopes_supported"] == ["dspace.read", "dspace.write"]
        info = _initialize(client, app)
        assert info["name"] == "dspace" and info["title"] == NAME
        pid = app.state.store.create_pending("c1", {"redirect_uri": "http://localhost/cb", "scopes": None})
        pl = client.get(f"/mcp/consent?req={pid}&lang=pl").text
        assert f"<title>Autoryzacja – {NAME}</title>" in pl and f'<header class="site">{NAME}</header>' in pl
        en = client.get(f"/mcp/consent?req={pid}&lang=en").text
        assert "<title>Authorize access – Fire Academy Repository</title>" in en
        assert "Upload a file – Fire Academy Repository" in client.get("/mcp/upload/nope?lang=en").text


def test_app_configured_title(settings):
    dspace, seen = dspace_with(sites({"name": NAME}))
    app = create_app(replace(settings, server_title="Test Repository"), dspace=dspace)
    with TestClient(app, base_url="https://repo.example.org") as client:
        assert client.get("/.well-known/oauth-protected-resource/mcp").json()["resource_name"] == "Test Repository"
        assert _initialize(client, app)["title"] == "Test Repository"
    assert not any(r.url.path.endswith("/core/sites") for r in seen)


def test_app_fallback_title(settings):
    dspace, _ = dspace_with(httpx.Response(503))
    app = create_app(settings, dspace=dspace)
    with TestClient(app, base_url="https://repo.example.org") as client:
        client.portal.call(app.state.site.refresh)
        assert client.get("/.well-known/oauth-protected-resource/mcp").json()["resource_name"] == FALLBACK_TITLE
        assert _initialize(client, app)["title"] == FALLBACK_TITLE
