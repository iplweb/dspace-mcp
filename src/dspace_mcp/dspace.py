# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Thin async client for the DSpace REST API, called with a user's token, or with none
(token None) for anonymous reads in the public mode."""

import base64
import binascii
import json
import logging
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any
from urllib.parse import unquote

import httpx

logger = logging.getLogger(__name__)

XSRF_HEADER = "DSPACE-XSRF-TOKEN"
XSRF_COOKIE = "DSPACE-XSRF-COOKIE"
# Cookie in which the Angular UI keeps the logged-in user's token
# (dspace-angular src/app/core/auth/models/auth-token-info.model.ts, TOKENITEM).
UI_TOKEN_COOKIE = "dsAuthInfo"
# Session cookie of dspace-plain-frontend; the token stays on its server (DSpaceClient.plain_token).
PLAIN_COOKIE = "plain_session"
# dspace-iplweb's two-factor login: what a refused login still needs (base64url JSON).
TWO_FACTOR_HEADER = "X-DSpace-Two-Factor"


class DSpaceError(Exception):
    """A DSpace request failed."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class DSpaceAuthError(DSpaceError):
    """The token (or the credentials) were not accepted by DSpace.

    two_factor: set when the password was right but the account has the two-factor
    login: {"ticket", "methods": ["totp", "key", "recovery"], "publicKey"?, "error"?}.
    """

    def __init__(self, message: str, status: int | None = None, two_factor: dict[str, Any] | None = None):
        super().__init__(message, status)
        self.two_factor = two_factor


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


def parse_two_factor(header: str | None) -> dict[str, Any] | None:
    """The X-DSpace-Two-Factor header of a refused login, or None."""
    if not header:
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    except (ValueError, binascii.Error):
        logger.warning("Unreadable %s header", TWO_FACTOR_HEADER)
        return None
    return data if isinstance(data, dict) else None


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

    @staticmethod
    def _bearer(token: str | None) -> dict[str, str]:
        """Authorization header for a user's token; none for an anonymous request (token None)."""
        return {"Authorization": f"Bearer {token}"} if token else {}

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
            raise DSpaceAuthError("DSpace refused the login", resp.status_code,
                                  parse_two_factor(resp.headers.get(TWO_FACTOR_HEADER)))
        if resp.status_code != 200:
            raise DSpaceError(f"DSpace login failed: HTTP {resp.status_code}", resp.status_code)
        auth = resp.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            raise DSpaceError("DSpace login returned no token", resp.status_code)
        return auth.removeprefix("Bearer ").strip()

    async def login(self, email: str, password: str) -> str:
        """Password login; returns a new JWT."""
        return await self._post_login(data={"user": email, "password": password})

    async def login_second_step(self, ticket: str, code: str = "", assertion: str = "") -> str:
        """Second step of a two-factor login: a code, or a security key's answer (JSON)."""
        answer = {"twoFactorAssertion": assertion} if assertion else {"twoFactorCode": code}
        return await self._post_login(data={"twoFactorTicket": ticket, **answer})

    async def plain_token(self, url: str, session: str) -> str | None:
        """Token of a user logged in to dspace-plain-frontend, asked from its server.

        url: its /_iplweb/session-info/token inside the network; only the session cookie is sent.
        """
        resp = await self.http.get(url, headers={"Cookie": f"{PLAIN_COOKIE}={session}", "X-Session-Token": "1"})
        if resp.status_code != 200:
            raise DSpaceError(f"dspace-plain session: HTTP {resp.status_code}", resp.status_code)
        try:
            data = resp.json()
        except ValueError as exc:
            raise DSpaceError("dspace-plain session: not JSON") from exc
        token = data.get("token") if isinstance(data, dict) and data.get("authenticated") is True else None
        return token if isinstance(token, str) and token.count(".") == 2 else None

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
        detail = ""
        try:
            body = resp.json()
            detail = (body.get("message") or "") if isinstance(body, dict) else ""
        except ValueError:
            pass  # body is not JSON; the status code says enough
        if resp.status_code == 401:
            if "Authorization" not in resp.request.headers:
                # Anonymous request: DSpace asks for a login, i.e. the object is not public.
                raise DSpaceError(f"{what}: not public (DSpace requires a login)", 401)
            raise DSpaceAuthError(f"{what}: DSpace session is not valid", 401)
        if resp.status_code == 403:
            raise DSpaceError(f"{what}: access denied by DSpace {detail}".strip(), 403)
        if resp.status_code == 404:
            raise DSpaceNotFound(f"{what}: not found", 404)
        raise DSpaceError(f"{what}: HTTP {resp.status_code} {detail}".strip(), resp.status_code)

    async def get(self, path: str, token: str | None, params: Any = None) -> dict[str, Any]:
        resp = await self.http.get(self._url(path), params=params, headers=self._bearer(token))
        self._check(resp, path)
        return resp.json()

    async def get_public(self, path: str, params: Any = None) -> dict[str, Any]:
        """An anonymous GET (public data such as the Site object)."""
        resp = await self.http.get(self._url(path), params=params)
        self._check(resp, path)
        return resp.json()

    async def get_location(self, path: str, token: str | None, params: Any = None) -> str:
        """Location of a redirect (used by /api/pid/find)."""
        resp = await self.http.get(self._url(path), params=params, headers=self._bearer(token))
        if resp.status_code in (301, 302, 303, 307, 308):
            return resp.headers["Location"]
        self._check(resp, path)
        raise DSpaceError(f"{path}: expected a redirect, got HTTP {resp.status_code}", resp.status_code)

    async def get_text(self, path: str, token: str | None, max_bytes: int) -> tuple[str, int | None]:
        """Body as text, read up to max_bytes. Returns (text, total size if known)."""
        headers = self._bearer(token)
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

    # --- Writes ---------------------------------------------------------------
    # DSpace wants the XSRF token (header + cookie) on every modifying request,
    # also with a Bearer token.

    async def _write_headers(self, token: str, content_type: str | None = None) -> dict[str, str]:
        xsrf = await self._xsrf(token)
        headers = {"Authorization": f"Bearer {token}", "X-XSRF-TOKEN": xsrf, "Cookie": f"{XSRF_COOKIE}={xsrf}"}
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    @staticmethod
    def _json_or_none(resp: httpx.Response) -> dict[str, Any] | None:
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            return None

    async def patch(self, path: str, token: str, ops: list[dict[str, Any]], params: Any = None) -> dict[str, Any] | None:
        headers = await self._write_headers(token, "application/json-patch+json")
        resp = await self.http.patch(self._url(path), params=params, headers=headers, content=json.dumps(ops))
        self._check(resp, path)
        return self._json_or_none(resp)

    async def post_json(self, path: str, token: str, body: Any = None, params: Any = None) -> dict[str, Any] | None:
        headers = await self._write_headers(token, "application/json")
        resp = await self.http.post(self._url(path), params=params, headers=headers, content=json.dumps(body or {}))
        self._check(resp, path)
        return self._json_or_none(resp)

    async def post_uri_list(self, path: str, token: str, uris: list[str], params: Any = None) -> dict[str, Any] | None:
        headers = await self._write_headers(token, "text/uri-list")
        resp = await self.http.post(self._url(path), params=params, headers=headers, content="\n".join(uris))
        self._check(resp, path)
        return self._json_or_none(resp)

    async def post_file(self, path: str, token: str, name: str, fileobj: Any, mimetype: str) -> dict[str, Any] | None:
        """Multipart upload with the file in the "file" part (submission upload step)."""
        headers = await self._write_headers(token)
        resp = await self.http.post(
            self._url(path), headers=headers, files={"file": (name, fileobj, mimetype)}, timeout=600
        )
        self._check(resp, path)
        return self._json_or_none(resp)
