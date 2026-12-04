import json
from urllib.parse import quote

import httpx
import pytest

from dspace_mcp.dspace import DSpaceAuthError, DSpaceClient, jwt_claims, token_from_ui_cookie

from .conftest import make_jwt


def test_ui_cookie_json_urlencoded():
    jwt = make_jwt(2_000_000_000)
    value = quote(json.dumps({"accessToken": jwt, "expires": 123}))
    assert token_from_ui_cookie(value) == jwt


@pytest.mark.parametrize("value", [None, "", "%7B%7D", "not-a-token", quote('{"accessToken": 5}')])
def test_ui_cookie_garbage(value):
    assert token_from_ui_cookie(value) is None


def test_ui_cookie_bare_bearer():
    jwt = make_jwt(2_000_000_000)
    assert token_from_ui_cookie(quote(f"Bearer {jwt}")) == jwt


def test_jwt_claims():
    assert jwt_claims(make_jwt(1234))["exp"] == 1234
    with pytest.raises(DSpaceAuthError):
        jwt_claims("nope")


class FakeDSpace:
    """Mimics DSpace's XSRF handling: a new token only for requests without the cookie."""

    def __init__(self):
        self.issued = 0
        self.logins = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        if request.url.path.endswith("/api/authn/status"):
            if "DSPACE-XSRF-COOKIE" in cookie:
                return httpx.Response(200, json={"authenticated": False})
            self.issued += 1
            x = f"x{self.issued}"
            return httpx.Response(
                200,
                json={"authenticated": False},
                headers={"DSPACE-XSRF-TOKEN": x, "Set-Cookie": f"DSPACE-XSRF-COOKIE={x}; Path=/server"},
            )
        if request.url.path.endswith("/api/authn/login"):
            x = request.headers.get("x-xsrf-token")
            if not x or f"DSPACE-XSRF-COOKIE={x}" not in cookie:
                return httpx.Response(403)
            self.logins.append(request)
            return httpx.Response(200, headers={"Authorization": "Bearer " + make_jwt(2_000_000_000)})
        return httpx.Response(404)


async def test_login_and_renew_repeatedly():
    fake = FakeDSpace()
    client = DSpaceClient("http://dspace/server", transport=httpx.MockTransport(fake))
    token = await client.login("a@b.c", "pw")
    assert b"user=a%40b.c" in fake.logins[0].content
    # Twice more: a remembered XSRF cookie must not break later logins.
    token = await client.renew(token)
    token = await client.renew(token)
    assert fake.logins[-1].headers["authorization"].startswith("Bearer ")
    assert len(fake.logins) == 3
    await client.aclose()


async def test_login_refused():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/status"):
            return httpx.Response(200, json={}, headers={"DSPACE-XSRF-TOKEN": "x"})
        return httpx.Response(401)

    client = DSpaceClient("http://dspace/server", transport=httpx.MockTransport(handler))
    with pytest.raises(DSpaceAuthError):
        await client.login("a@b.c", "bad")
