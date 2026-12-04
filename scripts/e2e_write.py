# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""End-to-end check of the write tools against a running server and a DSpace with
the demo data (a collection without workflow and one with a workflow).

    uv run python scripts/e2e_write.py --mcp http://localhost:8765/mcp \\
        --dspace http://localhost:8088/server --email admin@localhost.local --password admin

Creates items titled "MCP test ..." in --collection (default: "Sample Collection")
and one workflow item in --workflow-collection (default: "1-step Workflow collection").
"""

import argparse
import asyncio
import base64
import json
import re
import time

import httpx
import httpx2
from e2e import MemoryStorage, oauth_client
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client


def small_pdf(text: str) -> bytes:
    """A minimal one-page PDF showing `text`."""
    stream = f"BT /F1 12 Tf 20 100 Td ({text}) Tj ET".encode()
    objs = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 200]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
        b"<</Length %d>>stream\n" % len(stream) + stream + b"\nendstream",
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
    ]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


class Tools:
    def __init__(self, session: ClientSession):
        self.session = session

    async def ok(self, name: str, arguments: dict) -> dict:
        res = await self.session.call_tool(name, arguments)
        text = res.content[0].text if res.content else ""
        assert not res.is_error, f"{name} failed: {text}"
        return json.loads(text)

    async def error(self, name: str, arguments: dict) -> str:
        res = await self.session.call_tool(name, arguments)
        text = res.content[0].text if res.content else ""
        assert res.is_error, f"{name} should have failed: {text[:500]}"
        return text


async def connect(args, access: str, lang: str):
    storage = MemoryStorage()
    http = httpx2.AsyncClient(auth=oauth_client(args, storage, access, lang), timeout=120)
    return http, storage


async def read_only_checks(args) -> None:
    http, storage = await connect(args, "read", "en")
    async with http, streamable_http_client(args.mcp, http_client=http) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            t = Tools(session)
            assert storage.tokens.scope == "dspace.read", storage.tokens.scope
            msg = await t.error("preview_metadata_edit", {"edits": [{"item": "123456789/1", "changes": [
                {"op": "add", "field": "dc.subject", "value": "x"}]}]})
            assert "read-only" in msg, msg
            msg = await t.error("create_upload_link", {})
            assert "read-only" in msg, msg
            await t.ok("list_submission_collections", {})
            await t.ok("get_history", {"limit": 1})
            print("  read-only grant: write tools refused, read tools work")


async def find_collection(t: Tools, name: str) -> str:
    colls = (await t.ok("list_submission_collections", {"size": 100}))["collections"]
    match = [c for c in colls if c["name"] == name]
    assert match, f"no collection {name!r} among {[c['name'] for c in colls]}"
    return match[0]["uuid"]


def metadata_for(title: str) -> list[dict]:
    return [
        {"field": "dc.title", "value": title, "language": "en"},
        {"field": "dc.contributor.author", "value": "Doe, John"},
        {"field": "dc.contributor.author", "value": "Kowalska, Anna"},
        {"field": "dc.date.issued", "value": "2026-11"},
        {"field": "dc.type", "value": "Article"},
        {"field": "dc.language.iso", "value": "en"},
        {"field": "dc.subject", "value": "testing", "language": "en"},
        {"field": "dc.subject", "value": "repositories", "language": "en"},
        {"field": "dc.description.abstract", "value": "A generated PDF used to test the MCP write tools."},
    ]


async def write_checks(args) -> None:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    http, storage = await connect(args, "write", "pl")
    async with http, streamable_http_client(args.mcp, http_client=http) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            t = Tools(session)
            assert set(storage.tokens.scope.split()) == {"dspace.read", "dspace.write"}, storage.tokens.scope
            tools = {x.name: x for x in (await session.list_tools()).tools}
            ann = tools["apply_metadata_edit"].annotations
            assert ann.read_only_hint is False and ann.destructive_hint is True, ann
            print("  read-write grant; tools:", sorted(tools))

            coll = await find_collection(t, args.collection)
            wf_coll = await find_collection(t, args.workflow_collection)
            form = await t.ok("describe_submission_form", {"collection": coll})
            fields = {f["field"]: f for s in form["forms"] for f in s["fields"] if isinstance(f.get("field"), str)}
            assert fields["dc.title"]["required"], fields["dc.title"]
            assert "Article" in fields["dc.type"].get("allowed_values", []), fields["dc.type"]
            print(f"  form {form['submission_definition']}: {len(fields)} fields, required:",
                  [f for f, d in fields.items() if d["required"]])

            # Unknown field: refused before anything is created.
            msg = await t.error("prepare_submission", {"collection": coll, "metadata": [
                {"field": "dc.nonsense", "value": "x"}]})
            assert "not in this collection's submission form" in msg, msg
            # SSRF guard.
            msg = await t.error("prepare_submission", {"collection": coll, "metadata": metadata_for("x"),
                                                        "file_url": f"{args.dspace}/api"})
            assert "non-public address" in msg, msg
            print("  unknown field and internal file_url refused")

            # --- 1. New submission, file as base64, collection without workflow -------------------
            title = f"MCP test base64 {stamp}"
            pdf = small_pdf(title)
            prev = await t.ok("prepare_submission", {
                "collection": coll, "metadata": metadata_for(title),
                "file_base64": base64.b64encode(pdf).decode(), "file_name": "mcp-test.pdf"})
            assert not prev["errors"], prev["errors"]
            assert prev["files"][0]["format"] == "application/pdf", prev["files"]
            assert prev["metadata"]["dc.contributor.author"] == ["Doe, John", "Kowalska, Anna"], prev["metadata"]
            print(f"  prepare_submission (base64): workspace item {prev['workspace_item']}, "
                  f"license excerpt {len(prev.get('license_excerpt', ''))} chars")
            res = await t.ok("submit_submission", {"confirm_token": prev["confirm_token"]})
            assert res["status"] == "archived" and res.get("handle"), res
            item1 = res["item"]
            print(f"  submitted: {res['status']}, handle {res['handle']}")
            msg = await t.error("submit_submission", {"confirm_token": prev["confirm_token"]})
            assert "already used" in msg, msg
            got = await t.ok("get_item", {"item": res["handle"]})
            assert got["inArchive"] and got["metadata"]["dc.title"] == title, got
            assert got["bundles"] and got["bundles"][0]["files"], got["bundles"]

            # --- 2. Metadata edit with preview, batch over two items --------------------------------
            title2 = f"MCP test second {stamp}"
            prev2 = await t.ok("prepare_submission", {
                "collection": coll, "metadata": metadata_for(title2),
                "file_base64": base64.b64encode(small_pdf(title2)).decode(), "file_name": "second.pdf"})
            item2 = (await t.ok("submit_submission", {"confirm_token": prev2["confirm_token"]}))["item"]
            edits = [
                {"item": item, "changes": [
                    {"op": "replace", "field": "dc.contributor.author", "old_value": "Doe, John",
                     "value": "Doe, John A."},
                    {"op": "add", "field": "dc.subject", "value": "normalised", "language": "en"},
                    {"op": "remove", "field": "dc.subject", "old_value": "testing"},
                ]}
                for item in (item1, item2)
            ] + [{"item": item1, "changes": [{"op": "add", "field": "dc.subject", "value": "dup"}]},
                 {"item": item2, "changes": [{"op": "remove", "field": "dc.title.alternative", "old_value": "x"}]}]
            # The last two entries are skipped: each item may appear only once.
            preview = await t.ok("preview_metadata_edit", {"edits": edits})
            assert len(preview["items"]) == 2 and len(preview["skipped"]) == 2, preview
            print("  preview:", json.dumps(preview["items"][0]["diff"], ensure_ascii=False))
            got = await t.ok("get_item", {"item": item1})
            assert got["metadata"]["dc.contributor.author"][0] == "Doe, John", "preview must not write"
            applied = await t.ok("apply_metadata_edit", {"confirm_token": preview["confirm_token"]})
            assert applied["summary"] == {"ok": 2, "conflict": 0, "error": 0}, applied
            got = await t.ok("get_item", {"item": item1, "full_metadata": True})
            md = got["metadata"]
            assert md["dc.contributor.author"] == ["Doe, John A.", "Kowalska, Anna"], md
            assert md["dc.subject"] == ["repositories", "normalised"], md
            assert any("edited via MCP" in p for p in md["dc.description.provenance"]), md["dc.description.provenance"]
            print("  applied to 2 items; provenance note added")

            # Conflict: two previews of the same value, the second applied after the first.
            change = {"op": "replace", "field": "dc.contributor.author", "old_value": "Kowalska, Anna"}
            p1 = await t.ok("preview_metadata_edit", {"edits": [{"item": item1, "changes": [
                {**change, "value": "Kowalska, A."}]}]})
            p2 = await t.ok("preview_metadata_edit", {"edits": [{"item": item1, "changes": [
                {**change, "value": "Kowalska, Anna M."}]}]})
            await t.ok("apply_metadata_edit", {"confirm_token": p1["confirm_token"]})
            r2 = await t.ok("apply_metadata_edit", {"confirm_token": p2["confirm_token"]})
            assert r2["summary"]["conflict"] == 1, r2
            print("  stale preview -> conflict, not applied")

            # --- 3. New submission through the upload link, collection with a workflow -------------
            link = await t.ok("create_upload_link", {})
            msg = await t.error("prepare_submission", {"collection": wf_coll, "metadata": metadata_for("x"),
                                                        "upload_id": link["upload_id"]})
            assert "no file uploaded yet" in msg, msg
            title3 = f"MCP test upload link {stamp}"
            async with httpx.AsyncClient(headers={"Accept-Language": "en"}) as browser:
                page = await browser.get(link["upload_url"])
                assert page.status_code == 200 and 'type="file"' in page.text, page.text[:500]
                action = re.search(r'<form method="post" action="([^"]+)"', page.text).group(1).replace("&amp;", "&")
                up = await browser.post(action, files={"file": ("upload-test.pdf", small_pdf(title3),
                                                                "application/pdf")})
                assert up.status_code == 200 and "File uploaded" in up.text, up.text[:500]
            prev3 = await t.ok("prepare_submission", {"collection": wf_coll, "metadata": metadata_for(title3),
                                                      "upload_id": link["upload_id"]})
            assert not prev3["errors"] and prev3["files"][0]["name"] == "upload-test.pdf", prev3
            res3 = await t.ok("submit_submission", {"confirm_token": prev3["confirm_token"]})
            assert res3["status"] == "in_workflow" and res3.get("workflow_item"), res3
            print(f"  upload link -> workflow item {res3['workflow_item']} (item {res3['item']})")
            async with httpx.AsyncClient() as browser:
                again = await browser.get(link["upload_url"])
                assert again.status_code == 404, again.status_code

            # --- 4. History --------------------------------------------------------------------------
            hist = await t.ok("get_history", {"item": item1, "include_metadata": True})
            tools_seen = [e["tool"] for e in hist["entries"]]
            assert {"prepare_submission", "submit_submission", "apply_metadata_edit"} <= set(tools_seen), tools_seen
            edit = next(e for e in hist["entries"] if e["tool"] == "apply_metadata_edit" and e["result"] == "ok"
                        and any("Doe, John A." in d for d in e.get("diff", [])))
            assert edit["before"]["dc.contributor.author"][0]["value"] == "Doe, John", edit["before"]
            assert edit["after"]["dc.contributor.author"][0]["value"] == "Doe, John A.", edit["after"]
            assert any(e["result"] == "conflict" for e in hist["entries"]), tools_seen
            print(f"  history of item: {len(hist['entries'])} entries ({hist['scope']}):",
                  [f"{e['tool']}:{e['result']}" for e in hist["entries"]])
            recent = await t.ok("get_history", {"limit": 5})
            assert any(e["item"] == res3["item"] for e in recent["entries"]), recent
            print("  recent history includes the workflow submission")


async def run(args) -> None:
    await read_only_checks(args)
    await write_checks(args)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--mcp", required=True)
    p.add_argument("--dspace", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--mode", choices=["cookie", "form"], default="cookie")
    p.add_argument("--collection", default="Sample Collection", help="collection without a workflow")
    p.add_argument("--workflow-collection", default="1-step Workflow collection")
    args = p.parse_args()
    asyncio.run(run(args))
    print("OK")


if __name__ == "__main__":
    main()
