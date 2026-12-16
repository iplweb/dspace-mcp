# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Read-only DSpace tools. Results are compact dicts, not raw HAL.

Items are read with ?projection=allLanguages: by default DSpace 10 returns only the
values in the request's language when a field has values in several languages.
"""

import re
from typing import Any
from urllib.parse import urlparse

from .dspace import DSpaceClient, DSpaceNotFound

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HANDLE_RE = re.compile(r"(?:hdl:|https?://[^/]+/(?:handle/)?)?(\d[\w.]*/[\w.\-]+)$")

# Metadata fields left out of item results: long, internal, of no use to a reader.
HIDDEN_METADATA = ("dc.description.provenance",)
# Fields shown in search hits.
SUMMARY_FIELDS = {
    "dc.title": "title",
    "dc.contributor.author": "authors",
    "dc.date.issued": "date",
    "dc.type": "type",
    "dc.identifier.uri": "uri",
}
MAX_ABSTRACT = 500


def compact_metadata(metadata: dict[str, list[dict[str, Any]]], hide: tuple[str, ...] = HIDDEN_METADATA) -> dict:
    """{"dc.title": [{"value": "X", ...}]} -> {"dc.title": "X"}; lists only for repeated fields."""
    out: dict[str, Any] = {}
    for key, values in sorted((metadata or {}).items()):
        if key in hide:
            continue
        vals = [v.get("value") for v in values if v.get("value") not in (None, "")]
        if vals:
            out[key] = vals[0] if len(vals) == 1 else vals
    return out


def _first(metadata: dict, key: str) -> str | None:
    vals = (metadata or {}).get(key) or []
    return vals[0].get("value") if vals else None


def _all(metadata: dict, key: str) -> list[str]:
    return [v.get("value") for v in (metadata or {}).get(key) or [] if v.get("value")]


def ui_url(public_url: str, obj: dict[str, Any]) -> str | None:
    kind = {"item": "items", "community": "communities", "collection": "collections"}.get(obj.get("type", ""))
    if kind and obj.get("uuid"):
        return f"{public_url}/{kind}/{obj['uuid']}"
    return None


def summarize_object(public_url: str, obj: dict[str, Any]) -> dict[str, Any]:
    """Short form of an item, collection or community."""
    md = obj.get("metadata") or {}
    out: dict[str, Any] = {"type": obj.get("type"), "uuid": obj.get("uuid"), "name": obj.get("name")}
    if obj.get("handle"):
        out["handle"] = obj["handle"]
    if obj.get("type") == "item":
        for key, label in SUMMARY_FIELDS.items():
            if key == "dc.title":
                continue
            vals = _all(md, key)
            if vals:
                out[label] = vals if label == "authors" else vals[0]
        abstract = _first(md, "dc.description.abstract")
        if abstract:
            out["abstract"] = abstract if len(abstract) <= MAX_ABSTRACT else abstract[:MAX_ABSTRACT] + "…"
        if obj.get("entityType"):
            out["entityType"] = obj["entityType"]
        if obj.get("withdrawn"):
            out["withdrawn"] = True
    else:
        if obj.get("archivedItemsCount") is not None and obj["archivedItemsCount"] >= 0:
            out["items"] = obj["archivedItemsCount"]
        desc = _first(md, "dc.description.abstract")
        if desc:
            out["description"] = desc[:MAX_ABSTRACT]
    url = ui_url(public_url, obj)
    if url:
        out["url"] = url
    return out


def format_search(public_url: str, data: dict[str, Any], include_facets: bool) -> dict[str, Any]:
    sr = data.get("_embedded", {}).get("searchResult", {})
    page = sr.get("page", {})
    results = []
    for hit in sr.get("_embedded", {}).get("objects", []):
        obj = hit.get("_embedded", {}).get("indexableObject") or {}
        item = summarize_object(public_url, obj)
        highlights = hit.get("hitHighlights") or {}
        if highlights:
            item["highlights"] = {k: v[:3] for k, v in highlights.items()}
        results.append(item)
    out: dict[str, Any] = {
        "total": page.get("totalElements", 0),
        "page": page.get("number", 0),
        "pages": page.get("totalPages", 0),
        "results": results,
    }
    if include_facets:
        facets = {}
        for facet in data.get("_embedded", {}).get("facets", []):
            values = facet.get("_embedded", {}).get("values", [])
            if values:
                facets[facet["name"]] = [{"value": v.get("label"), "count": v.get("count")} for v in values]
        out["facets"] = facets
    return out


def format_bundles(public_url: str, data: dict[str, Any]) -> list[dict[str, Any]]:
    bundles = []
    for b in data.get("_embedded", {}).get("bundles", []):
        files = []
        for bs in b.get("_embedded", {}).get("bitstreams", {}).get("_embedded", {}).get("bitstreams", []):
            f: dict[str, Any] = {"uuid": bs.get("uuid"), "name": bs.get("name"), "size": bs.get("sizeBytes")}
            fmt = bs.get("_embedded", {}).get("format") or {}
            if fmt.get("mimetype"):
                f["mimetype"] = fmt["mimetype"]
            desc = _first(bs.get("metadata") or {}, "dc.description")
            if desc:
                f["description"] = desc
            f["download"] = f"{public_url}/bitstreams/{bs.get('uuid')}/download"
            files.append(f)
        bundles.append({"name": b.get("name"), "files": files})
    return bundles


def parse_object_id(value: str) -> tuple[str, str]:
    """("uuid", ...) or ("handle", "prefix/suffix") from a UUID, handle, hdl: or handle URL."""
    value = value.strip()
    if UUID_RE.match(value):
        return "uuid", value.lower()
    # A DSpace UI URL such as https://host/items/<uuid>
    tail = urlparse(value).path.rstrip("/").rsplit("/", 1)[-1] if "://" in value else ""
    if tail and UUID_RE.match(tail):
        return "uuid", tail.lower()
    m = HANDLE_RE.search(value)
    if m:
        return "handle", m.group(1)
    raise ValueError(f"not a UUID or handle: {value!r}")


class DSpaceTools:
    """Tool implementations; every call carries the user's DSpace token, or None (anonymous, public mode)."""

    def __init__(self, dspace: DSpaceClient, public_url: str):
        self.dspace = dspace
        self.public_url = public_url.rstrip("/")
        self._server_url: str | None = None

    async def resolve(self, token: str | None, value: str) -> str:
        """UUID of a DSpace object given as a UUID, handle or URL."""
        kind, ident = parse_object_id(value)
        if kind == "uuid":
            return ident
        location = await self.dspace.get_location("api/pid/find", token, params={"id": ident})
        uuid = urlparse(location).path.rstrip("/").rsplit("/", 1)[-1]
        if not UUID_RE.match(uuid):
            raise DSpaceNotFound(f"handle {ident} did not resolve to an object")
        return uuid

    async def whoami(self, token: str) -> dict[str, Any]:
        user = await self.dspace.status(token)
        if user is None:
            return {"authenticated": False}
        user = {"authenticated": True, **user}
        try:
            groups = await self.dspace.get(f"api/eperson/epersons/{user['uuid']}/groups", token, {"size": 50})
            user["groups"] = [g.get("name") for g in groups.get("_embedded", {}).get("groups", [])]
        except DSpaceNotFound:
            pass  # endpoint missing or not readable; groups are optional
        return user

    async def search(
        self,
        token: str | None,
        query: str,
        dso_type: str | None,
        scope: str | None,
        filters: list[dict[str, str]],
        sort: str | None,
        page: int,
        size: int,
        include_facets: bool,
    ) -> dict[str, Any]:
        params: list[tuple[str, str | int]] = [("page", page), ("size", size)]
        if query:
            params.append(("query", query))
        if dso_type:
            params.append(("dsoType", dso_type.upper()))
        if scope:
            params.append(("scope", await self.resolve(token, scope)))
        if sort:
            params.append(("sort", sort))
        for f in filters:
            params.append((f"f.{f['field']}", f"{f['value']},{f.get('operator') or 'equals'}"))
        data = await self.dspace.get("api/discover/search/objects", token, params)
        return format_search(self.public_url, data, include_facets)

    async def get_item(self, token: str | None, item: str, full_metadata: bool) -> dict[str, Any]:
        uuid = await self.resolve(token, item)
        data = await self.dspace.get(
            f"api/core/items/{uuid}", token, {"embed": "owningCollection", "projection": "allLanguages"}
        )
        out: dict[str, Any] = {
            "uuid": data.get("uuid"),
            "name": data.get("name"),
            "handle": data.get("handle"),
            "url": ui_url(self.public_url, data),
            "inArchive": data.get("inArchive"),
            "discoverable": data.get("discoverable"),
            "withdrawn": data.get("withdrawn"),
            "lastModified": data.get("lastModified"),
        }
        if data.get("entityType"):
            out["entityType"] = data["entityType"]
        coll = data.get("_embedded", {}).get("owningCollection")
        if coll:
            out["collection"] = {"uuid": coll.get("uuid"), "name": coll.get("name")}
        out["metadata"] = compact_metadata(data.get("metadata") or {}, () if full_metadata else HIDDEN_METADATA)
        bundles = await self.dspace.get(
            f"api/core/items/{uuid}/bundles", token, {"embed": ["bitstreams/format"], "size": 50}
        )
        out["bundles"] = format_bundles(self.public_url, bundles)
        return out

    async def browse(self, token: str | None, community: str | None, page: int, size: int) -> dict[str, Any]:
        params = {"page": page, "size": size}
        if not community:
            data = await self.dspace.get("api/core/communities/search/top", token, params)
            comms = data.get("_embedded", {}).get("communities", [])
            return {
                "level": "top",
                "total": data.get("page", {}).get("totalElements", len(comms)),
                "communities": [summarize_object(self.public_url, c) for c in comms],
            }
        uuid = await self.resolve(token, community)
        try:
            node = await self.dspace.get(f"api/core/communities/{uuid}", token)
        except DSpaceNotFound:
            coll = await self.dspace.get(f"api/core/collections/{uuid}", token)
            return {
                "collection": summarize_object(self.public_url, coll),
                "hint": "A collection has no children; use search with scope set to its uuid to list its items.",
            }
        subs = await self.dspace.get(f"api/core/communities/{uuid}/subcommunities", token, params)
        colls = await self.dspace.get(f"api/core/communities/{uuid}/collections", token, params)
        return {
            "community": summarize_object(self.public_url, node),
            "subcommunities": [summarize_object(self.public_url, c)
                               for c in subs.get("_embedded", {}).get("subcommunities", [])],
            "subcommunities_total": subs.get("page", {}).get("totalElements"),
            "collections": [summarize_object(self.public_url, c)
                            for c in colls.get("_embedded", {}).get("collections", [])],
            "collections_total": colls.get("page", {}).get("totalElements"),
        }

    async def can_download(self, token: str | None, bs: dict[str, Any]) -> bool:
        """Whether the caller may download this file (DSpace's canDownload feature, no download made)."""
        if not bs.get("uuid"):
            return False
        # DSpace accepts only its own server URL (dspace.server.url) here, not the one we call it at.
        if self._server_url is None:
            root = await self.dspace.get_public("api")
            self._server_url = (root.get("dspaceServer") or "").rstrip("/")
        uri = f"{self._server_url}/api/core/bitstreams/{bs['uuid']}"
        data = await self.dspace.get(
            "api/authz/authorizations/search/object", token, {"uri": uri, "feature": "canDownload"}
        )
        return bool((data.get("page") or {}).get("totalElements"))

    async def full_text(self, token: str | None, ident: str, offset: int, max_chars: int) -> dict[str, Any]:
        """Extracted text (TEXT bundle) of an item, or of one file of it.

        Text extracted from a file is given only if the caller may download that file: DSpace copies
        the file's policies to its text when filter-media runs, so a file restricted afterwards would
        otherwise still show through its text."""
        uuid = await self.resolve(token, ident)
        try:
            await self.dspace.get(f"api/core/items/{uuid}", token)
            item_uuid, wanted = uuid, None
        except DSpaceNotFound:
            bs = await self.dspace.get(f"api/core/bitstreams/{uuid}", token, {"embed": ["bundle/item", "format"]})
            bundle = bs.get("_embedded", {}).get("bundle") or {}
            mimetype = (bs.get("_embedded", {}).get("format") or {}).get("mimetype") or ""
            if bundle.get("name") != "TEXT" and mimetype.startswith("text/"):
                return await self._read(token, bs, offset, max_chars)  # a text file itself
            item_uuid = (bundle.get("_embedded", {}).get("item") or {}).get("uuid")
            wanted = bs.get("name") if bundle.get("name") == "TEXT" else f"{bs.get('name')}.txt"
            if not item_uuid:
                raise DSpaceNotFound("cannot find the item of this file") from None
        bundles = await self.dspace.get(f"api/core/items/{item_uuid}/bundles", token, {"embed": "bitstreams", "size": 50})
        files: dict[str, list[dict[str, Any]]] = {}
        for b in bundles.get("_embedded", {}).get("bundles", []):
            files.setdefault(b.get("name"), []).extend(
                b.get("_embedded", {}).get("bitstreams", {}).get("_embedded", {}).get("bitstreams", []))
        originals = {bs.get("name"): bs for bs in files.get("ORIGINAL", [])}
        texts = [t for t in files.get("TEXT", []) if not wanted or t.get("name") == wanted]
        readable = []
        for t in texts:
            source = originals.get((t.get("name") or "").removesuffix(".txt"))
            if source and await self.can_download(token, source):
                readable.append(t)
        if not readable:
            if texts:
                message = ("The extracted text is withheld: you may not download the file it was extracted "
                           "from (or that file cannot be found in the ORIGINAL bundle).")
            elif token is None:
                message = ("No public extracted text for this item. DSpace shows extracted text (the TEXT "
                           "bundle) to administrators only unless the repository makes it public; files may "
                           "also be restricted or not text-extractable.")
            else:
                message = ("No extracted text (TEXT bundle) for this item. Text is extracted by the "
                           "filter-media task; files may be restricted or not text-extractable.")
            return {"item": item_uuid, "text": None, "message": message}
        result = await self._read(token, readable[0], offset, max_chars)
        result["item"] = item_uuid
        if len(readable) > 1:
            result["other_texts"] = [{"uuid": t.get("uuid"), "name": t.get("name")} for t in readable[1:]]
        return result

    async def _read(self, token: str | None, bs: dict[str, Any], offset: int, max_chars: int) -> dict[str, Any]:
        # Characters are approximated by bytes for the read limit (UTF-8 text is mostly ASCII).
        text, total = await self.dspace.get_text(
            f"api/core/bitstreams/{bs['uuid']}/content", token, max_bytes=(offset + max_chars) * 4
        )
        chunk = text[offset : offset + max_chars]
        size = bs.get("sizeBytes") or total
        more = len(text) > offset + len(chunk) or (size is not None and size > (offset + max_chars) * 4)
        out = {
            "bitstream": {"uuid": bs.get("uuid"), "name": bs.get("name"), "size": size},
            "offset": offset,
            "chars": len(chunk),
            "truncated": more,
            "text": chunk,
        }
        if more:
            out["next_offset"] = offset + len(chunk)
        return out
