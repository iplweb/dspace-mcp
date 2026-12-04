"""The consent and login pages of the authorization step.

/authorize (SDK) -> provider.authorize() -> GET {mcp}/consent?req=...

The user is identified by the DSpace UI's own login: the UI keeps the JWT in the
dsAuthInfo cookie, which the browser also sends here (same host). If it holds a
valid token, the page asks for consent. Otherwise it links to the DSpace login
page and offers a plain e-mail + password form as a fallback.
"""

import hashlib
import hmac
import logging
import secrets
from html import escape
from typing import Any
from urllib.parse import urlparse

import httpx
from mcp.server.auth.provider import construct_redirect_uri
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import Settings
from .dspace import UI_TOKEN_COOKIE, DSpaceAuthError, DSpaceClient, DSpaceError, token_from_ui_cookie
from .grants import token_expiry
from .provider import DSpaceOAuthProvider
from .store import Store

logger = logging.getLogger(__name__)

BROWSER_COOKIE = "dspace_mcp_browser"

STYLE = """
body{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#222;line-height:1.45}
h1{font-size:1.35rem} .box{border:1px solid #ccc;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}
button,.button{font-size:1rem;padding:.5rem 1.1rem;border-radius:6px;border:1px solid #2b5797;
 background:#2b5797;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.secondary,.button.secondary{background:#fff;color:#2b5797}
label{display:block;margin:.6rem 0 .2rem} input{font-size:1rem;width:100%;padding:.4rem;box-sizing:border-box}
.muted{color:#666;font-size:.9rem} .error{color:#a00} code{background:#f3f3f3;padding:0 .2rem}
"""


def page(title: str, body: str, status: int = 200, cookie: tuple[str, str, bool, str] | None = None) -> HTMLResponse:
    html = (
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{escape(title)}</title>'
        f'<meta name="viewport" content="width=device-width,initial-scale=1"><style>{STYLE}</style></head>'
        f"<body>{body}</body></html>"
    )
    resp = HTMLResponse(html, status_code=status)
    # No form-action: after the consent POST the browser is redirected to the client.
    resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if cookie:
        name, value, secure, path = cookie
        resp.set_cookie(name, value, path=path, httponly=True, secure=secure, samesite="strict")
    return resp


class ConsentPages:
    def __init__(self, store: Store, dspace: DSpaceClient, provider: DSpaceOAuthProvider, settings: Settings):
        self.store = store
        self.dspace = dspace
        self.provider = provider
        self.settings = settings
        self._key = store.secret("csrf")

    # --- CSRF: the form token is bound to a random per-browser cookie ---------

    def _csrf(self, browser: str, pid: str) -> str:
        return hmac.new(self._key, f"{browser}|{pid}".encode(), hashlib.sha256).hexdigest()

    def _check_csrf(self, request: Request, form: Any, pid: str) -> bool:
        browser = request.cookies.get(BROWSER_COOKIE, "")
        sent = str(form.get("csrf", ""))
        if not browser or not hmac.compare_digest(sent, self._csrf(browser, pid)):
            return False
        origin = request.headers.get("origin")
        if origin and origin != "null":
            public = urlparse(self.settings.mcp_public_url)
            if origin.rstrip("/") != f"{public.scheme}://{public.netloc}":
                return False
        return True

    # --- Handlers -----------------------------------------------------------

    async def consent(self, request: Request) -> Response:
        if request.method == "POST":
            return await self._consent_post(request)
        pid = request.query_params.get("req", "")
        pending = self.store.get_pending(pid)
        if pending is None:
            return self._expired()
        user = await self._current_user(request, pending)
        return self._render(request, pending, user)

    async def login(self, request: Request) -> Response:
        """Fallback: e-mail + password, checked by DSpace (POST /api/authn/login)."""
        form = await request.form()
        pid = str(form.get("req", ""))
        pending = self.store.get_pending(pid)
        if pending is None:
            return self._expired()
        if not self._check_csrf(request, form, pid):
            return page("Error", "<h1>Invalid request</h1><p>Reload the page and try again.</p>", 400)
        email = str(form.get("email", "")).strip()
        password = str(form.get("password", ""))
        try:
            token = await self.dspace.login(email, password)
            user = await self.dspace.status(token)
        except DSpaceAuthError:
            return self._render(request, pending, None, error="DSpace did not accept this e-mail and password.")
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("Fallback login failed: %s", exc)
            return self._render(request, pending, None, error="DSpace is not reachable. Try again later.")
        if user is None:
            return self._render(request, pending, None, error="DSpace did not accept this e-mail and password.")
        self.store.set_pending_login(pid, token, user)
        return RedirectResponse(f"{self.settings.mcp_public_url}/consent?req={pid}", status_code=303)

    async def _consent_post(self, request: Request) -> Response:
        form = await request.form()
        pid = str(form.get("req", ""))
        pending = self.store.get_pending(pid)
        if pending is None:
            return self._expired()
        if not self._check_csrf(request, form, pid):
            return page("Error", "<h1>Invalid request</h1><p>Reload the page and try again.</p>", 400)
        params = pending["params"]
        if form.get("action") != "allow":
            self.store.delete_pending(pid)
            url = construct_redirect_uri(params["redirect_uri"], error="access_denied",
                                         error_description="The user denied access", state=params.get("state"))
            return RedirectResponse(url, status_code=303)

        source_token = await self._current_token(request, pending)
        user = await self._status(source_token) if source_token else None
        if user is None or not user.get("uuid"):
            return self._render(request, pending, None, error="Your DSpace session has ended. Log in again.")
        try:
            # Our own token, independent of the UI's (which the UI may renew or drop).
            token = await self.dspace.renew(source_token)
            exp = token_expiry(token)
        except DSpaceAuthError:
            return self._render(request, pending, None, error="Your DSpace session has ended. Log in again.")
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("Token renewal at consent failed: %s", exc)
            return self._render(request, pending, user, error="DSpace is not reachable. Try again later.")
        code = self.provider.create_code(pending, user, token, exp)
        self.store.delete_pending(pid)
        logger.info("Grant created for %s, client %s", user.get("email"), pending["client_id"])
        url = construct_redirect_uri(params["redirect_uri"], code=code, state=params.get("state"))
        return RedirectResponse(url, status_code=303)

    # --- Helpers ------------------------------------------------------------

    async def _current_token(self, request: Request, pending: dict[str, Any]) -> str | None:
        if pending.get("dspace_token"):
            return pending["dspace_token"]
        return token_from_ui_cookie(request.cookies.get(UI_TOKEN_COOKIE))

    async def _status(self, token: str) -> dict[str, Any] | None:
        try:
            return await self.dspace.status(token)
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("authn/status failed: %s", exc)
            return None

    async def _current_user(self, request: Request, pending: dict[str, Any]) -> dict[str, Any] | None:
        token = await self._current_token(request, pending)
        return await self._status(token) if token else None

    def _expired(self) -> HTMLResponse:
        return page(
            "Request expired",
            "<h1>This authorization request has expired</h1>"
            "<p>Start the connection again from your AI client.</p>",
            400,
        )

    def _render(self, request: Request, pending: dict[str, Any], user: dict[str, Any] | None,
                error: str | None = None) -> HTMLResponse:
        browser = request.cookies.get(BROWSER_COOKIE) or secrets.token_urlsafe(24)
        pid = pending["id"]
        csrf = self._csrf(browser, pid)
        client = self.store.get_client(pending["client_id"]) or {}
        client_name = escape(client.get("client_name") or pending["client_id"])
        redirect_host = escape(urlparse(pending["params"]["redirect_uri"]).netloc or "")
        hidden = f'<input type="hidden" name="req" value="{escape(pid)}"><input type="hidden" name="csrf" value="{csrf}">'
        prefix = escape(self.settings.mcp_public_url)
        err = f'<p class="error">{escape(error)}</p>' if error else ""
        if user:
            who = escape(user.get("name") or "")
            email = escape(user.get("email") or "")
            body = (
                f"<h1>Allow {client_name} to access DSpace?</h1>{err}"
                f'<div class="box"><p><b>{client_name}</b> (redirects to <code>{redirect_host}</code>) asks to use '
                f"DSpace as <b>{who}</b> &lt;{email}&gt;.</p>"
                "<p>It will see what you can see in DSpace. Read-only tools for now. "
                "You can revoke the access in the client; it also ends when you log out of DSpace.</p>"
                f'<form method="post" action="{prefix}/consent">{hidden}'
                '<button name="action" value="allow">Allow</button> '
                '<button class="secondary" name="action" value="deny">Deny</button></form></div>'
                f'<p class="muted">Not you? <a href="{escape(self.settings.dspace_public_url)}/logout" '
                'target="_blank" rel="noopener">Log out of DSpace</a>, then reload this page.</p>'
            )
        else:
            ui = escape(self.settings.dspace_public_url)
            body = (
                f"<h1>Log in to connect {client_name} to DSpace</h1>{err}"
                '<div class="box"><p>Log in to DSpace in a new tab, then come back here and continue.</p>'
                f'<p><a class="button" href="{ui}/login" target="_blank" rel="noopener">Log in to DSpace</a> '
                f'<a class="button secondary" href="{prefix}/consent?req={escape(pid)}">I have logged in, continue</a>'
                "</p></div>"
                '<div class="box"><p class="muted">Or log in here with your DSpace e-mail and password:</p>'
                f'<form method="post" action="{prefix}/login">{hidden}'
                '<label for="email">E-mail</label><input id="email" name="email" type="email" autocomplete="username" required>'
                '<label for="password">Password</label>'
                '<input id="password" name="password" type="password" autocomplete="current-password" required>'
                '<p><button>Log in</button></p></form></div>'
            )
        path = urlparse(self.settings.mcp_public_url).path or "/"
        return page("DSpace – authorize", body, cookie=(BROWSER_COOKIE, browser, self.settings.secure_cookies, path))
