from starlette.testclient import TestClient

from dspace_mcp.app import create_app


def test_routes(settings):
    app = create_app(settings)
    with TestClient(app, base_url="https://repo.example.org") as client:
        prm = client.get("/.well-known/oauth-protected-resource/mcp").json()
        assert prm["resource"] == "https://repo.example.org/mcp"
        assert prm["authorization_servers"] == ["https://repo.example.org/mcp"]
        for path in (
            "/.well-known/oauth-authorization-server/mcp",
            "/.well-known/oauth-authorization-server",
            "/mcp/.well-known/oauth-authorization-server",
        ):
            meta = client.get(path).json()
            assert meta["issuer"] == "https://repo.example.org/mcp"
            assert meta["authorization_endpoint"] == "https://repo.example.org/mcp/authorize"
        # The endpoints are where the metadata says they are.
        assert client.post("/mcp/register", json={"redirect_uris": ["http://localhost/cb"]}).status_code == 201
        assert client.post("/mcp/token", data={}).status_code in (400, 401)
        assert client.get("/authorize").status_code == 404
        r = client.post("/mcp", json={})
        assert r.status_code == 401
        assert "oauth-protected-resource/mcp" in r.headers["www-authenticate"]
        assert client.get("/mcp/consent?req=nope").status_code == 400
