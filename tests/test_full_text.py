"""get_full_text gives text extracted from a file only to who may download that file."""

import httpx
import pytest

from dspace_mcp.dspace import DSpaceClient
from dspace_mcp.tools import DSpaceTools

REST = "http://backend:8080/server"
ITEM = "11111111-0000-0000-0000-000000000000"
# name -> (uuid, bundle, downloadable)
FILES = {
    "open.pdf": ("22222222-0000-0000-0000-000000000001", "ORIGINAL", True),
    "open.pdf.txt": ("22222222-0000-0000-0000-000000000002", "TEXT", True),
    # Restricted after filter-media ran: its text kept the old, public policy.
    "closed.pdf": ("22222222-0000-0000-0000-000000000003", "ORIGINAL", False),
    "closed.pdf.txt": ("22222222-0000-0000-0000-000000000004", "TEXT", True),
    # Text without a matching source file.
    "orphan.txt": ("22222222-0000-0000-0000-000000000005", "TEXT", True),
}
BY_UUID = {uuid: (name, bundle, ok) for name, (uuid, bundle, ok) in FILES.items()}


def bitstream(name: str) -> dict:
    uuid = FILES[name][0]
    return {"uuid": uuid, "name": name, "sizeBytes": 10, "_links": {"self": {"href": f"{REST}/api/core/bitstreams/{uuid}"}}}


def handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path.removeprefix("/server/")
    if path == f"api/core/items/{ITEM}":
        return httpx.Response(200, json={"uuid": ITEM})
    if path.startswith("api/core/items/"):
        if path.endswith("/bundles"):
            bundles = {}
            for name, (_, bundle, _ok) in FILES.items():
                bundles.setdefault(bundle, []).append(bitstream(name))
            return httpx.Response(200, json={"_embedded": {"bundles": [
                {"name": b, "_embedded": {"bitstreams": {"_embedded": {"bitstreams": bs}}}} for b, bs in bundles.items()]}})
        return httpx.Response(404)
    if path == "api":
        return httpx.Response(200, json={"dspaceServer": "https://repo/server"})
    if path == "api/authz/authorizations/search/object":
        assert request.url.params["feature"] == "canDownload"
        # The URI must be DSpace's own server URL, not the internal address we call.
        prefix, uuid = request.url.params["uri"].rsplit("/", 1)
        if prefix != "https://repo/server/api/core/bitstreams":
            return httpx.Response(400)
        return httpx.Response(200, json={"page": {"totalElements": int(BY_UUID[uuid][2])}})
    for uuid, (name, bundle, _ok) in BY_UUID.items():
        if path == f"api/core/bitstreams/{uuid}":
            return httpx.Response(200, json={**bitstream(name), "_embedded": {
                "bundle": {"name": bundle, "_embedded": {"item": {"uuid": ITEM}}},
                "format": {"mimetype": "text/plain" if name.endswith(".txt") else "application/pdf"}}})
        if path == f"api/core/bitstreams/{uuid}/content":
            return httpx.Response(200, text=f"text of {name}")
    return httpx.Response(404)


@pytest.fixture
async def tools():
    dspace = DSpaceClient(REST, transport=httpx.MockTransport(handler))
    yield DSpaceTools(dspace, "https://repo")
    await dspace.aclose()


async def test_item_gives_only_the_text_of_downloadable_files(tools):
    result = await tools.full_text(None, ITEM, 0, 1000)
    assert result["text"] == "text of open.pdf.txt"
    assert "other_texts" not in result


@pytest.mark.parametrize("name", ["closed.pdf", "closed.pdf.txt", "orphan.txt"])
async def test_text_of_a_restricted_or_unmatched_file_is_withheld(tools, name):
    result = await tools.full_text("token", FILES[name][0], 0, 1000)
    assert result["text"] is None and "withheld" in result["message"]


async def test_text_of_a_downloadable_file(tools):
    for name in ("open.pdf", "open.pdf.txt"):
        assert (await tools.full_text(None, FILES[name][0], 0, 1000))["text"] == "text of open.pdf.txt"
