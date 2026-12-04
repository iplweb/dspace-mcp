from dataclasses import replace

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


def test_scopes_advertised(settings):
    app = create_app(settings)
    with TestClient(app, base_url="https://repo.example.org") as client:
        prm = client.get("/.well-known/oauth-protected-resource/mcp").json()
        assert prm["scopes_supported"] == ["dspace.read", "dspace.write"]
        meta = client.get("/.well-known/oauth-authorization-server/mcp").json()
        assert {"dspace.read", "dspace.write"} <= set(meta["scopes_supported"])
        reg = client.post("/mcp/register", json={"redirect_uris": ["http://localhost/cb"]}).json()
        assert reg["scope"] == "dspace.read dspace.write"


def _pending(app, client_name="Test client"):
    store = app.state.store
    store.save_client("c1", {"client_id": "c1", "client_name": client_name, "redirect_uris": ["http://localhost/cb"]})
    return store.create_pending("c1", {"redirect_uri": "http://localhost/cb", "scopes": None, "state": "s"})


def test_consent_language(settings):
    app = create_app(settings)
    with TestClient(app, base_url="https://repo.example.org") as client:
        pid = _pending(app)
        default = client.get(f"/mcp/consent?req={pid}")
        assert '<html lang="en"' in default.text  # MCP_DEFAULT_LANGUAGE
        pl = client.get(f"/mcp/consent?req={pid}", headers={"Accept-Language": "pl-PL,pl;q=0.9"})
        assert '<html lang="pl"' in pl.text and "Zaloguj się, aby połączyć Test client" in pl.text
        assert f"/mcp/consent?req={pid}&amp;lang=en" in pl.text  # switch link
        en = client.get(f"/mcp/consent?req={pid}", headers={"Accept-Language": "en-US,en;q=0.8"})
        polish_default = create_app(replace(settings, default_language="pl"))
        with TestClient(polish_default, base_url="https://repo.example.org") as other:
            assert '<html lang="pl"' in other.get(f"/mcp/consent?req={_pending(polish_default)}").text
        assert '<html lang="en"' in en.text and "Log in to connect Test client" in en.text
        # An explicit choice sticks (cookie), whatever the browser says.
        client.get(f"/mcp/consent?req={pid}&lang=en")
        again = client.get(f"/mcp/consent?req={pid}", headers={"Accept-Language": "pl"})
        assert '<html lang="en"' in again.text
        expired = client.get("/mcp/consent?req=nope&lang=pl")
        assert "wygasło" in expired.text


def test_upload_page(settings):
    app = create_app(settings)
    store = app.state.store
    with TestClient(app, base_url="https://repo.example.org") as client:
        assert client.get("/mcp/upload/nope").status_code == 404
        gid = store.create_grant("c1", {"uuid": "u1", "email": "a@b.c", "name": "A B"}, "jwt", 2e9)
        upload_id, token, _ = store.create_upload(gid, 1800)
        page = client.get(f"/mcp/upload/{token}", headers={"Accept-Language": "en"})
        assert page.status_code == 200 and 'enctype="multipart/form-data"' in page.text and "A B" in page.text
        empty = client.post(f"/mcp/upload/{token}?lang=en", files={"file": ("", b"", "application/pdf")})
        assert empty.status_code == 400 and "No file chosen" in empty.text
        done = client.post(f"/mcp/upload/{token}?lang=pl", files={"file": ("../art.pdf", b"%PDF-1.4", "application/pdf")})
        assert done.status_code == 200 and "Plik przesłany" in done.text
        row = store.get_upload(upload_id)
        assert row["name"] == "art.pdf" and row["size"] == 8 and open(row["path"], "rb").read() == b"%PDF-1.4"
        store.consume_upload(upload_id)
        assert client.get(f"/mcp/upload/{token}").status_code == 404
        # Revoking the grant kills its upload links.
        _, token2, _ = store.create_upload(gid, 1800)
        store.revoke_grant(gid, "test")
        assert client.get(f"/mcp/upload/{token2}").status_code == 404


def test_upload_too_large(settings):
    from dataclasses import replace

    small = replace(settings, max_file_bytes=10)
    app = create_app(small)
    store = app.state.store
    with TestClient(app, base_url="https://repo.example.org") as client:
        gid = store.create_grant("c1", {"uuid": "u1", "email": "a@b.c", "name": "A"}, "jwt", 2e9)
        upload_id, token, _ = store.create_upload(gid, 1800)
        r = client.post(f"/mcp/upload/{token}?lang=en", files={"file": ("a.pdf", b"x" * 100, "application/pdf")})
        assert r.status_code == 400 and "too large" in r.text
        assert not store.get_upload(upload_id)["uploaded"]
