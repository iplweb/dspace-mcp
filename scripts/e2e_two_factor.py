# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""End-to-end check of the consent page with dspace-iplweb's two-factor login and dspace-plain-frontend.

A real stack (backend with TWO_FACTOR_KEY, dspace-plain, this server, the proxy) at one
address, and Chromium with a virtual security key. The account must be a site
administrator without the second step; it is turned on and off again.

    uv run --with playwright python scripts/e2e_two_factor.py --site http://localhost:4410 \\
        --email admin@example.org --password ... [--shots DIR]
"""

import argparse
import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from playwright.sync_api import sync_playwright

REDIRECT = "http://localhost:3999/callback"


class Codes:
    """Codes not used yet; DSpace takes each time step once, at most one step ahead."""

    def __init__(self, secret: str):
        self.secret, self.last = secret, 0

    def next(self) -> str:
        while True:
            now = int(time.time()) // 30
            step = max(now - 1, self.last + 1)
            if step <= now + 1:
                self.last = step
                digest = hmac.new(base64.b32decode(self.secret), struct.pack(">Q", step), hashlib.sha1).digest()
                o = digest[-1] & 15
                return f"{(struct.unpack('>I', digest[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"
            time.sleep(1)


class Callback(BaseHTTPRequestHandler):
    """The client's redirect address."""

    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"back at the client")

    def log_message(self, *args) -> None:
        pass


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--site", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--shots")
    args = p.parse_args()
    site, mcp = args.site, args.site + "/mcp"
    threading.Thread(target=HTTPServer(("127.0.0.1", 3999), Callback).serve_forever, daemon=True).start()
    http = httpx.Client(timeout=30)
    client = http.post(mcp + "/register", json={"redirect_uris": [REDIRECT], "client_name": "e2e",
                                               "token_endpoint_auth_method": "none"}).json()

    with sync_playwright() as pw:
        context = pw.chromium.launch().new_context(locale="en-GB", viewport={"width": 900, "height": 800})
        page = context.new_page()
        problems: list[str] = []
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.on("console", lambda m: problems.append(m.text) if "Content Security" in m.text else None)
        cdp = context.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "usb", "hasResidentKey": False, "hasUserVerification": False,
            "automaticPresenceSimulation": True}})

        def shot(name: str) -> None:
            if args.shots:
                page.screenshot(path=f"{args.shots}/{name}.png", full_page=True)

        def authorize() -> str:
            verifier = secrets.token_urlsafe(48)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            page.goto(mcp + "/authorize?" + urlencode({
                "response_type": "code", "client_id": client["client_id"], "redirect_uri": REDIRECT, "state": "s",
                "code_challenge": challenge, "code_challenge_method": "S256", "resource": mcp}))
            return verifier

        def allow_and_use(verifier: str) -> None:
            assert args.email in page.inner_text("body"), page.inner_text("body")
            page.click("button[value=allow]")
            page.wait_for_url(REDIRECT + "**")
            code = parse_qs(urlparse(page.url).query)["code"][0]
            tokens = http.post(mcp + "/token", data={
                "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "resource": mcp,
                "client_id": client["client_id"], "code_verifier": verifier}).json()
            r = http.post(mcp, headers={"Authorization": f"Bearer {tokens['access_token']}",
                                        "Accept": "application/json, text/event-stream"},
                          json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": "whoami", "arguments": {}}})
            assert r.status_code == 200 and args.email in r.text, r.text

        def mcp_password() -> None:
            page.fill("#email", args.email)
            page.fill("#password", args.password)
            page.click("form[action$='/login'] button")

        def plain_password(next_path: str = "/profile/two-factor") -> None:
            page.goto(f"{site}/login?next={next_path}")
            page.fill("#login-email", args.email)
            page.fill("#login-password", args.password)
            page.click(".login-page form.login-form button[type=submit]")

        def plain_step(code: str) -> None:
            page.fill("#two-factor-code", code)
            page.click(".two-factor-form button[type=submit]")

        plain_password()
        page.goto(site + "/profile/two-factor/app")
        page.fill("#two-factor-password", args.password)
        page.click(".two-factor-form button[type=submit]")
        codes = Codes(page.inner_text(".two-factor-manual").replace(" ", ""))
        plain_step(codes.next())
        page.goto(site + "/profile/two-factor/key")
        plain_step(codes.next())
        page.click("[data-key=create]")
        page.wait_for_url("**/profile/two-factor")

        allow_and_use(authorize())
        print("ok   a user logged in to plain is recognised; the client works as that user")

        context.clear_cookies()
        plain_password()
        plain_step(codes.next())
        page.wait_for_url("**/profile/two-factor")
        verifier = authorize()
        shot("mcp-1-consent")
        allow_and_use(verifier)
        print("ok   the same after a two-factor login in plain")

        # the token's address: closed to the public and to scripts in a page
        url = "/_iplweb/session-info/token"
        cookie = next(c for c in context.cookies() if c["name"] == "plain_session")
        r = http.get(site + url, headers={"Cookie": f"plain_session={cookie['value']}", "X-Session-Token": "1"})
        assert r.status_code == 404 and "eyJ" not in r.text, r.text
        page.goto(site + "/")
        answer = page.evaluate("u => fetch(u, {headers: {'X-Session-Token': '1'}}).then(async r => [r.status, await r.text()])", url)
        assert answer[0] == 404 and "eyJ" not in answer[1], answer
        print("ok   the token is not given to the public site or a page's script")

        context.clear_cookies()
        verifier = authorize()
        mcp_password()
        shot("mcp-2-second-step")
        page.fill("#code", "000000")
        page.click("#second-step button:not([type=button])")
        assert "not accepted" in page.inner_text(".error[role=alert]:visible")
        page.fill("#code", codes.next())
        page.click("#second-step button:not([type=button])")
        allow_and_use(verifier)
        print("ok   the MCP form: password, a wrong code, then a right one")

        context.clear_cookies()
        verifier = authorize()
        mcp_password()
        page.click("#key")
        page.wait_for_selector("button[value=allow]")
        allow_and_use(verifier)
        print("ok   the MCP form: password and the security key")

        plain_password()
        page.click("[data-key=get]")
        page.wait_for_url("**/profile/two-factor")
        page.goto(site + "/profile/two-factor/off")
        page.click("[data-key=get]")
        page.wait_for_url("**/profile/two-factor")
        context.clear_cookies()
        verifier = authorize()
        mcp_password()
        allow_and_use(verifier)
        print("ok   the MCP form without the two-factor login, as before")
        assert not problems, problems


if __name__ == "__main__":
    main()
