# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""The consent and login pages of the authorization step.

/authorize (SDK) -> provider.authorize() -> GET {mcp}/consent?req=...

The user is identified by the DSpace UI's own login: the Angular UI keeps the JWT
in the dsAuthInfo cookie, which the browser also sends here (same host);
dspace-plain-frontend keeps it on its server, which is asked for it with the
session cookie (PLAIN_SESSION_TOKEN_URL). If there is a valid token, the page asks
for consent. Otherwise it links to the DSpace login page and offers a plain e-mail
+ password form as a fallback, with a second step (a code or a security key) for
accounts with dspace-iplweb's two-factor login. The user also chooses the access
level: read only (default) or read and write.

The upload page (GET/POST {mcp}/upload/<token>) takes one file for a new
submission; the secret token in the URL is bound to a grant.

All text comes from i18n.py (Polish or English).
"""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from mcp.server.auth.provider import construct_redirect_uri
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from . import i18n
from .config import Settings
from .crypto import derive_secret
from .dspace import (
    PLAIN_COOKIE,
    UI_TOKEN_COOKIE,
    DSpaceAuthError,
    DSpaceClient,
    DSpaceError,
    token_from_ui_cookie,
)
from .files import guess_mimetype, safe_filename
from .grants import token_expiry
from .provider import DSpaceOAuthProvider, granted_scopes, requested_write
from .ratelimit import LoginRateLimiter
from .site import SiteTitle
from .store import Store

logger = logging.getLogger(__name__)

BROWSER_COOKIE = "dspace_mcp_browser"
TWO_FACTOR_JS = Path(__file__).with_name("two_factor.js")
# plain_session: 32 random bytes, base64url or hex
PLAIN_SESSION = re.compile(r"[A-Za-z0-9_-]{16,200}")

STYLE = """
body{font-family:system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#222;line-height:1.45}
h1{font-size:1.35rem} .box{border:1px solid #ccc;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}
button,.button{font-size:1rem;padding:.5rem 1.1rem;border-radius:6px;border:1px solid #2b5797;
 background:#2b5797;color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.secondary,.button.secondary{background:#fff;color:#2b5797}
label{display:block;margin:.6rem 0 .2rem} input{font-size:1rem;width:100%;padding:.4rem;box-sizing:border-box}
.muted{color:#666;font-size:.9rem} .error{color:#a00} code{background:#f3f3f3;padding:0 .2rem}
.lang{float:right;font-size:.9rem} label.choice{display:flex;gap:.5rem;align-items:flex-start;margin:.5rem 0}
label.choice input{width:auto;margin-top:.3rem}
input[type=file]{border:2px dashed #2b5797;border-radius:8px;padding:2.5rem 1rem;background:#f5f8fd}
.site{color:#555;font-size:.95rem;margin:0 0 .25rem}
"""


def page(title: str, body: str, status: int = 200, cookies: list[tuple[str, str, bool, str]] | None = None,
         lang: str = i18n.DEFAULT, site: str | None = None, script: str | None = None) -> HTMLResponse:
    """A page; `site` (the repository's name) goes into the title and above the content; `script`: URL of its script."""
    full_title = f"{title} – {site}" if site else title
    header = f'<header class="site">{escape(site)}</header>' if site else ""
    html = (
        f'<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8"><title>{escape(full_title)}</title>'
        f'<meta name="viewport" content="width=device-width,initial-scale=1"><style>{STYLE}</style>'
        f'{f"<script src={chr(34)}{escape(script)}{chr(34)} defer></script>" if script else ""}</head>'
        f"<body>{header}{body}</body></html>"
    )
    resp = HTMLResponse(html, status_code=status)
    # No form-action: after the consent POST the browser is redirected to the client.
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'" + ("; script-src 'self'" if script else "")
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    for name, value, secure, path in cookies or []:
        resp.set_cookie(name, value, path=path, httponly=True, secure=secure, samesite="lax" if name == i18n.COOKIE
                        else "strict", max_age=365 * 86400 if name == i18n.COOKIE else None)
    return resp


def page_language(request: Request, form: Any = None, default: str = i18n.DEFAULT) -> str:
    explicit = request.query_params.get("lang") or (str(form.get("lang", "")) if form is not None else None)
    return i18n.negotiate(request.headers.get("accept-language"), explicit, request.cookies.get(i18n.COOKIE), default)


def switch_link(url: str, lang: str) -> str:
    """Link to the same page in the other language."""
    other = i18n.other(lang)
    sep = "&" if "?" in url else "?"
    return f'<a class="lang" href="{escape(f"{url}{sep}lang={other}")}" hreflang="{other}">{i18n.t(lang, "switch")}</a>'


def lang_cookie(request: Request, lang: str, secure: bool, path: str) -> list[tuple[str, str, bool, str]]:
    """Remember a language chosen with the switch link (not one taken from Accept-Language)."""
    if request.query_params.get("lang") != lang or request.cookies.get(i18n.COOKIE) == lang:
        return []
    return [(i18n.COOKIE, lang, secure, path)]


class SitePages:
    """Pages that carry the repository's name in the page's language."""

    site: SiteTitle | None = None

    def _page(self, *args: Any, lang: str, **kwargs: Any) -> HTMLResponse:
        return page(*args, lang=lang, site=self.site.get(lang) if self.site else None, **kwargs)


class ConsentPages(SitePages):
    def __init__(self, store: Store, dspace: DSpaceClient, provider: DSpaceOAuthProvider, settings: Settings,
                 limiter: LoginRateLimiter | None = None, site: SiteTitle | None = None):
        self.site = site
        self.store = store
        self.dspace = dspace
        self.provider = provider
        self.settings = settings
        self.limiter = limiter or LoginRateLimiter(
            settings.login_max_failures_ip, settings.login_max_failures_email, settings.login_window,
            settings.login_lockout, settings.login_lockout_max,
        )
        # The CSRF key: from MCP_SECRET_KEY if set (not stored anywhere), else random in the database.
        self._key = derive_secret(settings.secret_key, "csrf") if settings.secret_key else store.secret("csrf")
        self._path = urlparse(settings.mcp_public_url).path or "/"

    def _lang_cookie(self, request: Request, lang: str) -> list[tuple[str, str, bool, str]]:
        return lang_cookie(request, lang, self.settings.secure_cookies, self._path)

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

    def _invalid(self, lang: str) -> HTMLResponse:
        return self._page(i18n.t(lang, "error_title"), i18n.t(lang, "invalid_request"), 400, lang=lang)

    # --- Handlers -----------------------------------------------------------

    async def consent(self, request: Request) -> Response:
        if request.method == "POST":
            return await self._consent_post(request)
        lang = page_language(request, default=self.settings.default_language)
        pid = request.query_params.get("req", "")
        pending = self.store.get_pending(pid)
        if pending is None:
            return self._expired(lang)
        _, user = await self._current(request, pending)
        return self._render(request, pending, user, lang)

    async def login(self, request: Request) -> Response:
        """Fallback: e-mail + password, checked by DSpace (POST /api/authn/login)."""
        form = await request.form()
        lang = page_language(request, form, self.settings.default_language)
        pid = str(form.get("req", ""))
        pending = self.store.get_pending(pid)
        if pending is None:
            return self._expired(lang)
        if not self._check_csrf(request, form, pid):
            return self._invalid(lang)
        email = str(form.get("email", "")).strip()
        password = str(form.get("password", ""))
        ip = request.client.host if request.client else None
        wait = self.limiter.retry_after(ip, email)
        if wait:
            logger.warning("Fallback login refused (rate limit) for %r from %s, retry in %d s", email, ip, wait)
            resp = self._render(request, pending, None, lang, status=429,
                                error=i18n.t(lang, "too_many_attempts", minutes=max(1, -(-wait // 60))))
            resp.headers["Retry-After"] = str(wait)
            return resp
        try:
            token = await self.dspace.login(email, password)
            user = await self.dspace.status(token)
        except DSpaceAuthError as exc:
            if exc.two_factor and exc.two_factor.get("ticket"):
                return self._render_second_step(request, pending, exc.two_factor, lang)
            self.limiter.failure(ip, email)
            logger.info("Fallback login rejected by DSpace for %r from %s", email, ip)
            return self._render(request, pending, None, lang, error=i18n.t(lang, "bad_credentials"))
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("Fallback login failed: %r", exc)
            return self._render(request, pending, None, lang, error=i18n.t(lang, "dspace_down"))
        if user is None:
            self.limiter.failure(ip, email)
            return self._render(request, pending, None, lang, error=i18n.t(lang, "bad_credentials"))
        self.limiter.success(email)
        return self._logged_in(pid, token, user, lang)

    def _logged_in(self, pid: str, token: str, user: dict[str, Any], lang: str) -> Response:
        self.store.set_pending_login(pid, token, user)
        return RedirectResponse(f"{self.settings.mcp_public_url}/consent?req={pid}&lang={lang}", status_code=303)

    async def second_step(self, request: Request) -> Response:
        """Second step of the fallback login: a code or a security key's answer, checked by DSpace.

        The form carries DSpace's ticket for it (valid for minutes, useless without the code),
        not the password. DSpace limits wrong codes per account; failures count here per address.
        """
        form = await request.form()
        lang = page_language(request, form, self.settings.default_language)
        pid = str(form.get("req", ""))
        pending = self.store.get_pending(pid)
        if pending is None:
            return self._expired(lang)
        if not self._check_csrf(request, form, pid):
            return self._invalid(lang)
        ip = request.client.host if request.client else None
        wait = self.limiter.retry_after(ip, None)
        if wait:
            logger.warning("Second login step refused (rate limit) from %s, retry in %d s", ip, wait)
            resp = self._render(request, pending, None, lang, status=429,
                                error=i18n.t(lang, "too_many_attempts", minutes=max(1, -(-wait // 60))))
            resp.headers["Retry-After"] = str(wait)
            return resp
        try:
            token = await self.dspace.login_second_step(
                str(form.get("ticket", "")), str(form.get("code", "")).strip(), str(form.get("assertion", ""))
            )
            user = await self.dspace.status(token)
        except DSpaceAuthError as exc:
            self.limiter.failure(ip, None)
            step = exc.two_factor or {}
            logger.info("Second login step rejected by DSpace from %s (%s)", ip, step.get("error"))
            if step.get("ticket"):
                return self._render_second_step(request, pending, step, lang)
            return self._render(request, pending, None, lang, error=i18n.t(lang, "second_expired"))
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("Second login step failed: %r", exc)
            return self._render(request, pending, None, lang, error=i18n.t(lang, "dspace_down"))
        if user is None:
            return self._render(request, pending, None, lang, error=i18n.t(lang, "session_ended"))
        self.limiter.success(user.get("email"))  # wrong passwords before it, as after a login without this step
        return self._logged_in(pid, token, user, lang)

    def script(self) -> Response:
        return Response(TWO_FACTOR_JS.read_text(encoding="utf-8"), media_type="text/javascript",
                        headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"})

    async def _consent_post(self, request: Request) -> Response:
        form = await request.form()
        lang = page_language(request, form, self.settings.default_language)
        pid = str(form.get("req", ""))
        pending = self.store.get_pending(pid)
        if pending is None:
            return self._expired(lang)
        if not self._check_csrf(request, form, pid):
            return self._invalid(lang)
        params = pending["params"]
        if form.get("action") != "allow":
            self.store.delete_pending(pid)
            url = construct_redirect_uri(params["redirect_uri"], error="access_denied",
                                         error_description="The user denied access", state=params.get("state"))
            return RedirectResponse(url, status_code=303)

        source_token, user = await self._current(request, pending)
        if source_token is None or user is None or not user.get("uuid"):
            return self._render(request, pending, None, lang, error=i18n.t(lang, "session_ended"))
        try:
            # Our own token, independent of the UI's (which the UI may renew or drop).
            token = await self.dspace.renew(source_token)
            exp = token_expiry(token)
        except DSpaceAuthError:
            return self._render(request, pending, None, lang, error=i18n.t(lang, "session_ended"))
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("Token renewal at consent failed: %s", exc)
            return self._render(request, pending, user, lang, error=i18n.t(lang, "dspace_down"))
        scopes = granted_scopes(params.get("scopes"), form.get("access") == "write")
        code = self.provider.create_code(pending, user, token, exp, scopes)
        self.store.delete_pending(pid)
        logger.info("Grant created for %s, client %s, scopes %s", user.get("email"), pending["client_id"], scopes)
        url = construct_redirect_uri(params["redirect_uri"], code=code, state=params.get("state"))
        return RedirectResponse(url, status_code=303)

    # --- Helpers ------------------------------------------------------------

    async def _current(self, request: Request, pending: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
        """The user and the DSpace token: from the form here, else the login in the DSpace UI."""
        if pending.get("dspace_token"):
            return pending["dspace_token"], await self._status(pending["dspace_token"])
        token = token_from_ui_cookie(request.cookies.get(UI_TOKEN_COOKIE))
        if token and (user := await self._status(token)):
            return token, user
        # Also after a stale dsAuthInfo, left from before a change of the frontend.
        token = await self._plain_token(request)
        return (token, await self._status(token)) if token else (None, None)

    async def _plain_token(self, request: Request) -> str | None:
        url, session = self.settings.plain_session_token_url, request.cookies.get(PLAIN_COOKIE)
        # The cookie's value goes into a header of our own request: only what plain itself makes.
        if not url or not session or not PLAIN_SESSION.fullmatch(session):
            return None
        try:
            return await self.dspace.plain_token(url, session)
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("Asking dspace-plain who is logged in failed: %r", exc)
            return None

    async def _status(self, token: str) -> dict[str, Any] | None:
        try:
            return await self.dspace.status(token)
        except (DSpaceError, httpx.HTTPError) as exc:
            logger.warning("authn/status failed: %s", exc)
            return None

    def _expired(self, lang: str) -> HTMLResponse:
        return self._page(i18n.t(lang, "expired_title"), i18n.t(lang, "expired"), 400, lang=lang)

    def _key_works_here(self) -> bool:
        """Security keys belong to the DSpace UI's address: usable only when these pages have the same one."""
        here, ui = urlparse(self.settings.mcp_public_url), urlparse(self.settings.dspace_public_url)
        return (here.scheme, here.netloc) == (ui.scheme, ui.netloc)

    def _hidden(self, browser: str, pid: str, lang: str) -> str:
        return (f'<input type="hidden" name="req" value="{escape(pid)}">'
                f'<input type="hidden" name="csrf" value="{self._csrf(browser, pid)}">'
                f'<input type="hidden" name="lang" value="{lang}">')

    def _render_second_step(self, request: Request, pending: dict[str, Any], step: dict[str, Any],
                            lang: str) -> HTMLResponse:
        """The form for a code or a security key; step: DSpaceAuthError.two_factor."""
        t = lambda key, **kw: i18n.t(lang, key, **kw)
        browser = request.cookies.get(BROWSER_COOKIE) or secrets.token_urlsafe(24)
        pid = pending["id"]
        prefix = escape(self.settings.mcp_public_url)
        problem = step.get("error")
        err = f'<p class="error" role="alert">{t("second_locked" if problem == "locked" else "second_invalid")}</p>' \
            if problem else ""
        public_key = step.get("publicKey") if self._key_works_here() else None
        key = ""
        if public_key:
            key = (
                f'<p>{t("second_key_intro")}</p><p class="error" id="key-error" role="alert" hidden></p>'
                f'<p><button type="button" id="key" hidden data-public-key="{escape(json.dumps(public_key))}" '
                f'data-failed="{escape(t("second_key_failed"))}" data-unsupported="{escape(t("second_key_unsupported"))}">'
                f'{t("second_key")}</button></p><noscript><p>{t("second_key_noscript")}</p></noscript>'
                f'<p><b>{t("second_or")}</b></p>'
            )
        kind = "app" if "totp" in (step.get("methods") or []) else "recovery"
        body = (
            f'<h1>{t("second_h1")}</h1>{err}<div class="box">'
            f'<form method="post" action="{prefix}/login/second-step" id="second-step">{self._hidden(browser, pid, lang)}'
            f'<input type="hidden" name="ticket" value="{escape(str(step["ticket"]))}">'
            f'<input type="hidden" name="assertion" value="">{key}'
            f'<label for="code">{t(f"second_code_{kind}")}</label>'
            '<input id="code" name="code" type="text" autocomplete="one-time-code" autocapitalize="characters" '
            f'spellcheck="false" maxlength="40" required aria-describedby="code-hint"{"" if key else " autofocus"}>'
            f'<p class="muted" id="code-hint">{t(f"second_code_{kind}_hint")}</p>'
            f'<p><button>{t("login")}</button></p></form></div>'
            f'<p><a href="{prefix}/consent?req={escape(pid)}&amp;lang={lang}">{t("second_restart")}</a></p>'
        )
        cookies = [(BROWSER_COOKIE, browser, self.settings.secure_cookies, self._path)]
        return self._page(t("second_h1"), body, status=401 if problem else 200, cookies=cookies, lang=lang,
                          script=f"{self.settings.mcp_public_url}/two-factor.js" if key else None)

    def _render(self, request: Request, pending: dict[str, Any], user: dict[str, Any] | None, lang: str,
                error: str | None = None, status: int = 200) -> HTMLResponse:
        t = lambda key, **kw: i18n.t(lang, key, **kw)
        browser = request.cookies.get(BROWSER_COOKIE) or secrets.token_urlsafe(24)
        pid = pending["id"]
        client = self.store.get_client(pending["client_id"]) or {}
        client_name = escape(client.get("client_name") or pending["client_id"])
        redirect = urlparse(pending["params"]["redirect_uri"])
        # Custom-scheme redirects (desktop apps) have no host: show the scheme instead.
        redirect_host = escape(redirect.netloc or f"{redirect.scheme}:")
        hidden = self._hidden(browser, pid, lang)
        prefix = escape(self.settings.mcp_public_url)
        err = f'<p class="error">{escape(error)}</p>' if error else ""
        here = f"{self.settings.mcp_public_url}/consent?req={pid}"
        switch = switch_link(here, lang)
        if user:
            # dspace-plain-frontend logs out with its menu's button, not at an address
            logout = "/" if self.settings.plain_session_token_url and PLAIN_COOKIE in request.cookies else "/logout"
            if requested_write(pending["params"].get("scopes")):
                access = (
                    f"<p>{t('consent_scope')}</p>"
                    '<label class="choice"><input type="radio" name="access" value="read" checked>'
                    f"<span>{t('scope_read')}</span></label>"
                    '<label class="choice"><input type="radio" name="access" value="write">'
                    f"<span>{t('scope_write')}</span></label>"
                )
            else:
                access = f"<p>{t('scope_read')}</p><p class=\"muted\">{t('scope_write_unavailable')}</p>"
            body = (
                f"{switch}<h1>{t('consent_h1', client=client_name)}</h1>{err}"
                f'<div class="box"><form method="post" action="{prefix}/consent">{hidden}'
                f"<p>{t('consent_who', client=client_name, host=redirect_host, name=escape(user.get('name') or ''),
                        email=escape(user.get('email') or ''))}</p>"
                f"{access}<p class=\"muted\">{t('consent_revoke')}</p>"
                f'<button name="action" value="allow">{t("allow")}</button> '
                f'<button class="secondary" name="action" value="deny">{t("deny")}</button></form></div>'
                f'<p class="muted">{t("not_you", logout=escape(self.settings.dspace_public_url) + logout)}</p>'
            )
        else:
            ui = escape(self.settings.dspace_public_url)
            body = (
                f"{switch}<h1>{t('login_h1', client=client_name)}</h1>{err}"
                f'<div class="box"><p>{t("login_ui")}</p>'
                f'<p><a class="button" href="{ui}/login" target="_blank" rel="noopener">{t("login_ui_button")}</a> '
                f'<a class="button secondary" href="{escape(here)}&amp;lang={lang}">{t("login_continue")}</a>'
                "</p></div>"
                f'<div class="box"><p class="muted">{t("login_form_intro")}</p>'
                f'<form method="post" action="{prefix}/login">{hidden}'
                f'<label for="email">{t("email")}</label>'
                '<input id="email" name="email" type="email" autocomplete="username" required>'
                f'<label for="password">{t("password")}</label>'
                '<input id="password" name="password" type="password" autocomplete="current-password" required>'
                f'<p><button>{t("login")}</button></p></form></div>'
            )
        cookies = [(BROWSER_COOKIE, browser, self.settings.secure_cookies, self._path), *self._lang_cookie(request, lang)]
        return self._page(t("authorize_title"), body, status=status, cookies=cookies, lang=lang)


class UploadPages(SitePages):
    """GET/POST {mcp}/upload/<token>: one file for a new submission, from the browser."""

    def __init__(self, store: Store, settings: Settings, site: SiteTitle | None = None):
        self.site = site
        self.store = store
        self.settings = settings
        self._path = urlparse(settings.mcp_public_url).path or "/"

    def _live(self, token: str) -> dict[str, Any] | None:
        row = self.store.get_upload_by_token(token)
        if row is None or row["consumed"] or row["expires"] < time.time():
            return None
        grant = self.store.get_grant(row["grant_id"])
        if grant is None or grant.revoked:
            return None
        return {**row, "grant": grant}

    async def handle(self, request: Request) -> Response:
        token = request.path_params["token"]
        lang = page_language(request, default=self.settings.default_language)
        t = lambda key, **kw: i18n.t(lang, key, **kw)
        upload = self._live(token)
        if upload is None:
            return self._page(t("upload_title"), t("upload_gone"), 404, lang=lang)
        limit = self.settings.max_file_bytes
        error = ""
        if request.method == "POST":
            length = request.headers.get("content-length", "")
            if not length.isdigit():
                # Browsers always send the length of a form post; without it the size is only
                # known after the whole body has been spooled to disk.
                return self._page(t("upload_title"), t("upload_no_file"), 411, lang=lang)
            if int(length) > limit + 64 * 1024:
                error = t("upload_too_large", limit=i18n.human_size(limit))
            else:
                done = await self._receive(request, upload, lang)
                if isinstance(done, Response):
                    return done
                error = done
        client = self.store.get_client(upload["grant"].client_id) or {}
        url = f"{self.settings.mcp_public_url}/upload/{token}"
        until = time.strftime("%H:%M", time.localtime(upload["expires"]))
        current = ""
        if upload["uploaded"]:
            current = f'<p class="muted">✓ {escape(upload["name"])} ({i18n.human_size(upload["size"])})</p>'
        body = (
            f"{switch_link(url, lang)}<h1>{t('upload_h1')}</h1>"
            f'{f"<p class=error>{escape(error)}</p>" if error else ""}'
            f'<div class="box"><p>{t("upload_intro", client=escape(client.get("client_name") or "MCP"),
                                       name=escape(upload["grant"].name or upload["grant"].email or ""),
                                       limit=i18n.human_size(limit))}</p>{current}'
            f'<form method="post" action="{escape(url)}?lang={lang}" enctype="multipart/form-data">'
            f'<label for="file">{t("upload_file")}</label><input id="file" name="file" type="file" required>'
            f'<p><button>{t("upload_button")}</button></p></form>'
            f'<p class="muted">{t("upload_expires", time=until)}</p></div>'
        )
        return self._page(t("upload_title"), body, 400 if error else 200, lang=lang,
                    cookies=lang_cookie(request, lang, self.settings.secure_cookies, self._path))

    async def _receive(self, request: Request, upload: dict[str, Any], lang: str) -> Response | str:
        """Store the posted file; a response on success, an error message otherwise."""
        limit = self.settings.max_file_bytes
        form = await request.form(max_files=1, max_fields=5)
        part = form.get("file")
        if part is None or isinstance(part, str) or not part.filename:
            return i18n.t(lang, "upload_no_file")
        os.makedirs(self.settings.upload_dir, mode=0o700, exist_ok=True)
        path = os.path.join(self.settings.upload_dir, f"{upload['id']}.bin")
        size = 0
        with open(path, "wb") as f:
            while chunk := await part.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    break
                f.write(chunk)
        await form.close()
        if size > limit or size == 0:
            os.unlink(path)
            return i18n.t(lang, "upload_too_large", limit=i18n.human_size(limit)) if size else i18n.t(lang, "upload_no_file")
        name = safe_filename(part.filename)
        self.store.set_upload_file(upload["id"], path, name, guess_mimetype(name, part.content_type), size)
        logger.info("Upload %s: %s, %d bytes", upload["id"], name, size)
        return self._page(i18n.t(lang, "upload_done_title"),
                    i18n.t(lang, "upload_done", name=escape(name), size=i18n.human_size(size)), lang=lang)
