# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""End-to-end check of the anonymous endpoint (MCP_PUBLIC=true) against a running server.

Connects without any authentication, checks that only the read tools are offered, and,
when given, that a public item can be read and a restricted item or file cannot.

    uv run python scripts/e2e_public.py --mcp http://localhost:8765/mcp/public \\
        --public <uuid of a public item> --hidden <uuid of a restricted item or file>
"""

import argparse
import asyncio
import json
import sys

from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

READ_TOOLS = {"search", "get_item", "browse", "get_full_text"}


def text_of(result) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


async def run(args) -> int:
    failures = 0

    def check(ok: bool, what: str, detail: str = "") -> None:
        nonlocal failures
        print(f"{'ok  ' if ok else 'FAIL'} {what}" + (f": {detail}" if detail and not ok else ""))
        failures += not ok

    async with streamable_http_client(args.mcp) as (read, write, *_), ClientSession(read, write) as session:
        init = await session.initialize()
        print(f"server: {init.server_info.name} / {init.server_info.title} {init.server_info.version}")
        tools = {t.name for t in (await session.list_tools()).tools}
        check(tools == READ_TOOLS, "only the read tools are offered", str(sorted(tools)))

        r = await session.call_tool("search", {"query": "*", "size": 3})
        check(not r.is_error, "search works anonymously", text_of(r)[:300])
        r = await session.call_tool("browse", {})
        check(not r.is_error, "browse works anonymously", text_of(r)[:300])
        r = await session.call_tool("whoami", {})
        check(r.is_error, "whoami is not available")

        if args.public:
            r = await session.call_tool("get_item", {"item": args.public})
            check(not r.is_error, "the public item can be read", text_of(r)[:300])
            if not r.is_error:
                files = [b.get("name") for b in json.loads(text_of(r)).get("bundles", [])]
                print(f"     bundles visible anonymously: {files}")
            r = await session.call_tool("get_full_text", {"id": args.public, "max_chars": 200})
            print(f"     its full text: {text_of(r)[:200]!r}")
        for hidden in args.hidden or []:
            r = await session.call_tool("get_full_text", {"id": hidden, "max_chars": 200})
            body = text_of(r)
            leaked = not r.is_error and json.loads(body).get("text")
            check(not leaked, f"no text of the restricted {hidden}", body[:300])
            print(f"     answer: {body[:200]}")
    print("all checks passed" if not failures else f"{failures} check(s) failed")
    return 1 if failures else 0


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mcp", required=True, help="URL of the public endpoint, e.g. http://localhost:8765/mcp/public")
    p.add_argument("--public", help="UUID or handle of a public item")
    p.add_argument("--hidden", action="append", help="UUID of a restricted item or file (repeatable)")
    sys.exit(asyncio.run(run(p.parse_args())))


if __name__ == "__main__":
    main()
