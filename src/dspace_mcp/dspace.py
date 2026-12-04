"""Thin async client for the DSpace REST API, always called with a user's token."""

import base64
import binascii
from http.cookiejar import CookieJar, DefaultCookiePolicy
import json
import logging
from typing import Any
from urllib.parse import unquote

import httpx

logger = logging.getLogger(__name__)

XSRF_HEADER = "DSPACE-XSRF-TOKEN"
XSRF_COOKIE = "DSPACE-XSRF-COOKIE"
# Cookie in which the Angular UI keeps the logged-in user's token
# (dspace-angular src/app/core/auth/models/auth-token-info.model.ts, TOKENITEM).
UI_TOKEN_COOKIE = "dsAuthInfo"


class DSpaceError(Exception):
    """A DSpace request failed."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class DSpaceAuthError(DSpaceError):
    """The token (or the credentials) were not accepted by DSpace."""


class DSpaceNotFound(DSpaceError):
    pass


def jwt_claims(token: str) -> dict[str, Any]:
    """Claims of a DSpace JWT, without verifying the signature.

    Only used on tokens DSpace has just handed to us, to read "exp" and "eid".
    """
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError, binascii.Error) as exc:
        raise DSpaceAuthError("not a JWT") from exc


def token_from_ui_cookie(value: str | None) -> str | None:
    """Extract the JWT from the UI's dsAuthInfo cookie.

    The UI stores JSON {"accessToken": "...", "expires": ...}, URL-encoded by js-cookie.
    """
    if not value:
        return None
    raw = unquote(value)
    try:
        data = json.loads(raw)
    except ValueError:
        data = raw
    if isinstance(data, dict):
        token = data.get("accessToken")
    elif isinstance(data, str):
        token = data
    else:
        return None
    if not isinstance(token, str):
        return None
    token = token.removeprefix("Bearer ").strip()
    return token if token.count(".") == 2 else None


class DSpaceClient:
    def __init__(self, base_url: str, timeout: float = 30.0, transport: httpx.AsyncBaseTransport | None = None):
        self.base_url = base_url.rstrip("/")
        # No cookie jar: one client serves all users, and a remembered XSRF cookie
        # would stop DSpace from issuing the fresh XSRF token each login needs.
        no_cookies = CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))
        self.http = httpx.AsyncClient(
            timeout=timeout, transport=transport, follow_redirects=False, cookies=no_cookies
        )

    async def aclose(self) -> None:
        await self.http.aclose()

    def _url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"

    # --- Authentication -----------------------------------------------------

    async def _xsrf(self, token: str | None = None) -> str:
        """Get a fresh XSRF token: DSpace issues one to any request without the cookie."""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        resp = await self.http.get(self._url("api/authn/status"), headers=headers)
        xsrf = resp.headers.get(XSRF_HEADER)
        if not xsrf:
            raise DSpaceError(f"DSpace did not send {XSRF_HEADER}", resp.status_code)
        return xsrf

    async def _post_login(self, *, token: str | None = None, data: dict[str, str] | None = None) -> str:
        xsrf = await self._xsrf(token)
        headers = {"X-XSRF-TOKEN": xsrf, "Cookie": f"{XSRF_COOKIE}={xsrf}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        resp = await self.http.post(self._url("api/authn/login"), headers=headers, data=data)
        if resp.status_code in (401, 403):
            raise DSpaceAuthError("DSpace refused the login", resp.status_code)
        if resp.status_code != 200:
            raise DSpaceError(f"DSpace login failed: HTTP {resp.status_code}", resp.status_code)
        auth = resp.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise DSpaceError("DSpace login returned no token", resp.status_code)
        return auth.removeprefix("Bearer ").strip()

    async def login(self, email: str, password: str) -> str:
        """Password login; returns a new JWT."""
        return await self._post_login(data={"user": email, "password": password})

    async def renew(self, token: str) -> str:
        """Exchange a valid token for a new one with a fresh expiry (the old one stays valid)."""
        return await self._post_login(token=token)

    async def status(self, token: str) -> dict[str, Any] | None:
        """The authenticated EPerson for this token, or None if DSpace does not accept it."""
        resp = await self.http.get(
            self._url("api/authn/status"),
            params={"embed": "eperson"},
            headers={"Authorization": f"Bearer {token}"},
        )
        if resp.status_code == 401:
            return None
        if resp.status_code != 200:
            raise DSpaceError(f"authn/status: HTTP {resp.status_code}", resp.status_code)
        data = resp.json()
        if not data.get("authenticated"):
            return None
        eperson = data.get("_embedded", {}).get("eperson") or {}
        return {
            "uuid": eperson.get("uuid"),
            "email": eperson.get("email"),
            "name": eperson.get("name"),
            "authenticationMethod": data.get("authenticationMethod"),
        }

    # --- Data ---------------------------------------------------------------

    def _check(self, resp: httpx.Response, what: str) -> None:
        if resp.status_code < 400:
            return
        if resp.status_code == 401:
            raise DSpaceAuthError(f"{what}: DSpace session is not valid", 401)
        if resp.status_code == 403:
            raise DSpaceError(f"{what}: access denied by DSpace", 403)
        if resp.status_code == 404:
            raise DSpaceNotFound(f"{what}: not found", 404)
        detail = ""
        try:
            detail = resp.json().get("message") or ""
        except ValueError:
            pass  # body is not JSON; the status code says enough
        raise DSpaceError(f"{what}: HTTP {resp.status_code} {detail}".strip(), resp.status_code)

    async def get(self, path: str, token: str, params: Any = None) -> dict[str, Any]:
        resp = await self.http.get(self._url(path), params=params, headers={"Authorization": f"Bearer {token}"})
        self._check(resp, path)
        return resp.json()

    async def get_location(self, path: str, token: str, params: Any = None) -> str:
        """Location of a redirect (used by /api/pid/find)."""
        resp = await self.http.get(self._url(path), params=params, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code in (301, 302, 303, 307, 308):
            return resp.headers["Location"]
        self._check(resp, path)
        raise DSpaceError(f"{path}: expected a redirect, got HTTP {resp.status_code}", resp.status_code)

    async def get_text(self, path: str, token: str, max_bytes: int) -> tuple[str, int | None]:
        """Body as text, read up to max_bytes. Returns (text, total size if known)."""
        headers = {"Authorization": f"Bearer {token}"}
        async with self.http.stream("GET", self._url(path), headers=headers) as resp:
            if resp.status_code >= 400:
                await resp.aread()
                self._check(resp, path)
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= max_bytes:
                    break
            total = resp.headers.get("Content-Length")
        data = b"".join(chunks)[:max_bytes]
        return data.decode("utf-8", errors="replace"), int(total) if total and total.isdigit() else None
