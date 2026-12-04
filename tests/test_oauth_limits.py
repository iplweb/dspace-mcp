import time
from dataclasses import replace

import pytest
from starlette.testclient import TestClient

from dspace_mcp.app import create_app
from dspace_mcp.crypto import derive_secret
from dspace_mcp.ratelimit import RequestRateLimiter, parse_rate
from dspace_mcp.store import Store

USER = {"uuid": "u1", "email": "a@b.c", "name": "A"}
REG = {"redirect_uris": ["http://localhost/cb"]}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_parse_rate():
    assert parse_rate("60/3600", (1, 1)) == (60, 3600)
    assert parse_rate("", (5, 10)) == (5, 10)
    assert parse_rate("off", (5, 10)) == (0, 1)
    assert parse_rate("30", (5, 10)) == (30, 60)
    for bad in ("x/10", "10/0", "-1/10"):
        with pytest.raises(ValueError):
            parse_rate(bad, (1, 1))


def test_request_limiter_sliding_window():
    clock = Clock()
    rl = RequestRateLimiter(3, 100, clock=clock)
    assert [rl.hit("a") for _ in range(3)] == [0, 0, 0]
    clock.now += 10
    assert rl.hit("a") == 90
    assert rl.hit("b") == 0
    clock.now += 91
    assert rl.hit("a") == 0
    assert RequestRateLimiter(0, 100).hit("a") == 0


def test_endpoints_rate_limited(settings):
    app = create_app(replace(settings, rate_register=(2, 3600), rate_token=(3, 600), rate_authorize=(2, 600)))
    with TestClient(app, base_url="https://repo.example.org") as client:
        assert client.post("/mcp/register", json=REG).status_code == 201
        assert client.post("/mcp/register", json=REG).status_code == 201
        r = client.post("/mcp/register", json=REG)
        assert r.status_code == 429 and int(r.headers["retry-after"]) > 3500
        assert r.json()["error"] == "too_many_requests"
        for _ in range(3):
            assert client.post("/mcp/token", data={}).status_code in (400, 401)
        assert client.post("/mcp/token", data={}).status_code == 429
        for _ in range(2):
            assert client.get("/mcp/authorize").status_code != 429
        assert client.get("/mcp/authorize").status_code == 429
        # Other paths are not limited.
        assert client.get("/mcp/healthz").status_code == 200


def test_limits_are_per_address(settings):
    app = create_app(replace(settings, rate_register=(1, 3600)))
    # No lifespan (the MCP session manager runs once per app); the OAuth routes do not need it.
    a = TestClient(app, base_url="https://repo.example.org", client=("10.0.0.1", 1))
    b = TestClient(app, base_url="https://repo.example.org", client=("10.0.0.2", 1))
    assert a.post("/mcp/register", json=REG).status_code == 201
    assert a.post("/mcp/register", json=REG).status_code == 429
    assert b.post("/mcp/register", json=REG).status_code == 201


def test_client_cap(settings):
    app = create_app(replace(settings, max_clients=2))
    store = app.state.store
    with TestClient(app, base_url="https://repo.example.org") as client:
        assert client.post("/mcp/register", json=REG).status_code == 201
        assert client.post("/mcp/register", json=REG).status_code == 201
        r = client.post("/mcp/register", json=REG)
        assert r.status_code == 503 and r.headers["retry-after"] == "3600"
        assert store.count_clients() == 2
        # Stale registrations are cleaned up to make room.
        store._exec("UPDATE clients SET created = ?", (time.time() - 2 * 86400,))
        assert client.post("/mcp/register", json=REG).status_code == 201
        assert store.count_clients() == 1


def _client(store, cid, age):
    store.save_client(cid, {"client_id": cid, "redirect_uris": ["http://localhost/cb"]})
    store._exec("UPDATE clients SET created = ? WHERE client_id = ?", (time.time() - age, cid))


def test_cleanup_clients(settings):
    store = Store(settings.db_path)
    day = 86400
    _client(store, "fresh-unused", 3600)
    _client(store, "old-unused", 2 * day)
    _client(store, "active", 60 * day)
    store.create_grant("active", USER, "jwt", 2e9)
    _client(store, "recently-revoked", 60 * day)
    g = store.create_grant("recently-revoked", USER, "jwt", 2e9)
    store.revoke_grant(g, "test")
    _client(store, "long-revoked", 60 * day)
    old = store.create_grant("long-revoked", USER, "jwt", 2e9)
    store.revoke_grant(old, "test")
    store._exec("UPDATE grants SET created = ?, last_used = ?, revoked = ? WHERE id = ?",
                (time.time() - 50 * day, time.time() - 45 * day, time.time() - 40 * day, old))
    store._exec("DELETE FROM tokens")

    assert store.cleanup_clients(day, 30 * day) == 2
    left = {r["client_id"] for r in store._db.execute("SELECT client_id FROM clients")}
    assert left == {"fresh-unused", "active", "recently-revoked"}
    assert store.get_grant(old) is None  # revoked long ago, no tokens: dropped
    assert store.get_grant(g) is not None


def test_csrf_key_from_secret(settings):
    keyed = create_app(replace(settings, secret_key="a csrf test secret, long enough"))
    assert keyed.state.consent_pages._key == derive_secret("a csrf test secret, long enough", "csrf")
    assert derive_secret("a csrf test secret, long enough", "csrf") != derive_secret(
        "a csrf test secret, long enough", "other")
    plain = create_app(settings)
    assert plain.state.consent_pages._key == plain.state.store.secret("csrf")
