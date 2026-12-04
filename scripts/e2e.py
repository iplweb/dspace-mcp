# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""End-to-end check against a running server: OAuth flow + tool calls.

The SDK's OAuth client does discovery, dynamic registration and PKCE; this script
plays the browser at the authorization step, either with the DSpace UI cookie
(dsAuthInfo, as left by a UI login) or through the fallback login form.

    uv run python scripts/e2e.py --mcp http://localhost:8765/mcp \\
        --dspace http://localhost:8088/server --email admin@localhost.local --password admin \\
        --mode cookie|form
"""

import argparse
import asyncio
import hashlib
import json
import re
import sqlite3
import time
from urllib.parse import parse_qs, quote, urlparse

import httpx
import httpx2
from mcp.client.auth import OAuthClientProvider
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

REDIRECT = "http://localhost:3999/callback"


class MemoryStorage:
    def __init__(self):
        self.tokens: OAuthToken | None = None
        self.client: OAuthClientInformationFull | None = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, client_info):
        self.client = client_info


async def dspace_ui_cookie(dspace: str, email: str, password: str) -> str:
    """Log in like the UI does and build its dsAuthInfo cookie value."""
    async with httpx.AsyncClient() as http:
        r = await http.get(f"{dspace}/api/authn/status")
        xsrf = r.headers["DSPACE-XSRF-TOKEN"]
        r = await http.post(
            f"{dspace}/api/authn/login",
            data={"user": email, "password": password},
            headers={"X-XSRF-TOKEN": xsrf, "Cookie": f"DSPACE-XSRF-COOKIE={xsrf}"},
        )
        r.raise_for_status()
        token = r.headers["Authorization"].removeprefix("Bearer ")
    return quote(json.dumps({"accessToken": token, "expires": 0}, separators=(",", ":")))


def form_fields(html: str, action_suffix: str) -> tuple[str, dict[str, str]]:
    m = re.search(r'<form method="post" action="([^"]*' + re.escape(action_suffix) + r')">(.*?)</form>', html, re.S)
    assert m, f"no form {action_suffix} in page:\n{html[:2000]}"
    fields = dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', m.group(2)))
    return m.group(1), fields


# Page texts the script looks for, per language of the consent page.
TEXTS = {
    "en": {"login": "Log in to connect", "bad": "did not accept", "allow": "Allow"},
    "pl": {"login": "Zaloguj się, aby połączyć", "bad": "nie przyjął", "allow": "Zezwól"},
}


async def browser(auth_url: str, mode: str, args, access: str = "read", lang: str = "en") -> AuthorizationCodeResult:
    """Play the user at the authorization step; access is "read" or "write" (the consent choice)."""
    cookies = {}
    if mode == "cookie":
        cookies["dsAuthInfo"] = await dspace_ui_cookie(args.dspace, args.email, args.password)
    texts = TEXTS[lang]
    headers = {"Accept-Language": "pl-PL,pl;q=0.9,en;q=0.5" if lang == "pl" else "en-GB,en;q=0.9"}
    async with httpx.AsyncClient(cookies=cookies, follow_redirects=False, headers=headers) as http:
        r = await http.get(auth_url)
        assert r.status_code in (302, 307), (r.status_code, r.text)
        consent_url = r.headers["Location"]
        r = await http.get(consent_url)
        assert r.status_code == 200, r.text
        assert f'<html lang="{lang}"' in r.text, r.text[:300]
        if mode == "form":
            assert texts["login"] in r.text, r.text
            action, fields = form_fields(r.text, "/login")
            r = await http.post(action, data={**fields, "email": args.email, "password": "wrong"})
            assert texts["bad"] in r.text, r.text
            action, fields = form_fields(r.text, "/login")
            r = await http.post(action, data={**fields, "email": args.email, "password": args.password})
            assert r.status_code == 303, (r.status_code, r.text)
            r = await http.get(r.headers["Location"])
        assert texts["allow"] in r.text and args.email in r.text, r.text
        assert 'name="access" value="write"' in r.text, "consent page offers no write access"
        print(f"  consent page shows the user ({mode}, {lang})")
        action, fields = form_fields(r.text, "/consent")
        # Without the browser cookie the CSRF check must fail.
        bad = await httpx.AsyncClient().post(action, data={**fields, "action": "allow"})
        assert bad.status_code == 400, bad.status_code
        r = await http.post(action, data={**fields, "action": "allow", "access": access})
        assert r.status_code == 303, (r.status_code, r.text)
        loc = urlparse(r.headers["Location"])
        assert loc.geturl().startswith(REDIRECT), loc
        q = parse_qs(loc.query)
        return AuthorizationCodeResult(code=q["code"][0], state=q.get("state", [None])[0])


def oauth_client(args, storage: "MemoryStorage", access: str = "read", lang: str = "en") -> OAuthClientProvider:
    pending: dict[str, str] = {}

    async def redirect_handler(url: str) -> None:
        pending["url"] = url

    async def callback_handler() -> AuthorizationCodeResult:
        return await browser(pending["url"], args.mode, args, access, lang)

    return OAuthClientProvider(
        server_url=args.mcp,
        client_metadata=OAuthClientMetadata(
            client_name="e2e test client",
            redirect_uris=[REDIRECT],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="client_secret_post",
        ),
        storage=storage,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
    )


async def run(args) -> None:
    storage = MemoryStorage()
    oauth = oauth_client(args, storage, "read", args.lang)
    async with httpx2.AsyncClient(auth=oauth, timeout=60) as http:
        async with streamable_http_client(args.mcp, http_client=http) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                print("  tools:", [t.name for t in tools.tools])
                for name, arguments in [
                    ("whoami", {}),
                    ("browse", {}),
                    ("search", {"query": "*", "size": 3, "include_facets": True}),
                    ("get_item", {"item": "00000000-0000-0000-0000-000000000000"}),
                ]:
                    res = await session.call_tool(name, arguments)
                    text = res.content[0].text if res.content else ""
                    print(f"  {name}: error={res.is_error} {text[:300]}")
                    if name == "whoami":
                        assert not res.is_error and args.email in text, text
                # With content in the repository: fetch a real item and its full text.
                res = await session.call_tool(
                    "search", {"query": "*", "size": 20, "dso_type": "ITEM"})
                hits = json.loads(res.content[0].text).get("results", []) if not res.is_error else []
                for hit in hits:
                    res = await session.call_tool("get_item", {"item": hit["uuid"]})
                    print(f"  get_item({hit['name'][:40]}): error={res.is_error} "
                          f"{res.content[0].text[:300]}")
                    assert not res.is_error, res.content[0].text
                    res = await session.call_tool(
                        "get_full_text", {"id": hit["uuid"], "max_chars": 200})
                    print(f"  get_full_text: error={res.is_error} {res.content[0].text[:300]}")
                    if not res.is_error:
                        break
                else:
                    print("  (no items with full text among the first results)")
                if args.full_text_item:
                    res = await session.call_tool(
                        "get_full_text", {"id": args.full_text_item, "max_chars": 300})
                    print(f"  get_full_text({args.full_text_item}): error={res.is_error} "
                          f"{res.content[0].text[:500]}")
                    assert not res.is_error and '"text": null' not in res.content[0].text
    print("  token:", storage.tokens.access_token[:8], "... refresh:", bool(storage.tokens.refresh_token))

    # Refresh grant, then revoke, then the access token must stop working.
    async with httpx.AsyncClient() as h:
        c = storage.client
        base = args.mcp
        r = await h.post(f"{base}/token", data={
            "grant_type": "refresh_token", "refresh_token": storage.tokens.refresh_token,
            "client_id": c.client_id, "client_secret": c.client_secret or ""})
        assert r.status_code == 200, r.text
        new = r.json()
        print("  refresh ok, rotated:", new["refresh_token"] != storage.tokens.refresh_token)
        r = await h.post(f"{base}/token", data={
            "grant_type": "refresh_token", "refresh_token": storage.tokens.refresh_token,
            "client_id": c.client_id, "client_secret": c.client_secret or ""})
        assert r.status_code == 400, ("old refresh token must be dead", r.text)
        r = await h.post(base, headers={"Authorization": f"Bearer {new['access_token']}",
                                        "Accept": "application/json, text/event-stream"},
                         json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        print("  new access token on /mcp:", r.status_code)
        if args.db:
            # Pretend the grant's DSpace token is about to expire: the next request must renew it.
            db = sqlite3.connect(args.db, isolation_level=None)
            gid = db.execute("SELECT grant_id FROM tokens WHERE hash = ?",
                             (hashlib.sha256(new["access_token"].encode()).hexdigest(),)).fetchone()[0]
            db.execute("UPDATE grants SET dspace_exp = ? WHERE id = ?", (time.time() + 60, gid))
            r = await h.post(base, headers={"Authorization": f"Bearer {new['access_token']}",
                                            "Accept": "application/json, text/event-stream"},
                             json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            exp = db.execute("SELECT dspace_exp FROM grants WHERE id = ?", (gid,)).fetchone()[0]
            assert r.status_code == 200 and exp > time.time() + 1500, (r.status_code, exp - time.time())
            print(f"  DSpace token renewed, now valid for {int(exp - time.time())} s")
            # An already expired DSpace token cannot be renewed: the grant dies, the bearer token gets 401.
            db.execute("UPDATE grants SET dspace_exp = ? WHERE id = ?", (time.time() - 5, gid))
            r = await h.post(base, headers={"Authorization": f"Bearer {new['access_token']}",
                                            "Accept": "application/json, text/event-stream"},
                             json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            reason = db.execute("SELECT revoke_reason FROM grants WHERE id = ?", (gid,)).fetchone()[0]
            assert r.status_code == 401, r.status_code
            print(f"  expired DSpace token: 401, grant revoked ({reason})")
            r = await h.post(f"{base}/token", data={
                "grant_type": "refresh_token", "refresh_token": new["refresh_token"],
                "client_id": c.client_id, "client_secret": c.client_secret or ""})
            assert r.status_code == 400, r.text
            print("  refresh after that:", r.status_code, r.json().get("error"))
            return
        r = await h.post(f"{base}/revoke", data={
            "token": new["refresh_token"], "client_id": c.client_id, "client_secret": c.client_secret or ""})
        assert r.status_code == 200, r.text
        r = await h.post(base, headers={"Authorization": f"Bearer {new['access_token']}",
                                        "Accept": "application/json, text/event-stream"},
                         json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert r.status_code == 401, r.status_code
        print("  after revoke: 401")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--mcp", required=True)
    p.add_argument("--dspace", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--db", help="server database: also test DSpace token renewal and expiry")
    p.add_argument("--mode", choices=["cookie", "form"], default="cookie")
    p.add_argument("--lang", choices=["en", "pl"], default="en", help="language of the consent page")
    p.add_argument("--full-text-item", help="UUID of an item that has a TEXT bundle")
    args = p.parse_args()
    asyncio.run(run(args))
    print("OK")


if __name__ == "__main__":
    main()
