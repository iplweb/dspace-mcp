# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Assembles the MCP server: OAuth endpoints, consent pages and DSpace tools.

URL layout (public URL https://host/mcp; the app sees the full path, no prefix stripping):

    /mcp                                        MCP endpoint (Streamable HTTP, Bearer token)
    /mcp/public                                 anonymous read-only MCP endpoint (MCP_PUBLIC=true only)
    /mcp/authorize /token /register /revoke     OAuth endpoints (SDK)
    /mcp/consent /mcp/login                     consent page, fallback login form
    /mcp/login/second-step, /mcp/two-factor.js  its second step (two-factor login)
    /mcp/upload/<token>                         one-time file upload page (new submissions)
    /.well-known/oauth-protected-resource/mcp   RFC 9728 metadata (SDK)
    /.well-known/oauth-authorization-server/mcp RFC 8414 metadata for issuer https://host/mcp
    /.well-known/oauth-authorization-server     same document, for clients that look at the root
    /mcp/.well-known/oauth-authorization-server same document, for clients that append to the issuer
    /healthz, /mcp/healthz                      liveness
"""

import asyncio
import contextlib
import logging
import os
import re
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Literal
from urllib.parse import urlparse

import httpx
from mcp.server.auth.handlers.metadata import ProtectedResourceMetadataHandler
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.routes import build_resource_metadata_url, cors_middleware
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.auth import ProtectedResourceMetadata
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import __version__
from .config import Settings
from .crypto import TokenCipher
from .dspace import DSpaceAuthError, DSpaceClient, DSpaceError, DSpaceNotFound
from .grants import GrantManager, GrantRevoked
from .pages import ConsentPages, UploadPages
from .provider import SCOPES, VALID_SCOPES, DSpaceAccessToken, DSpaceOAuthProvider, can_write
from .ratelimit import RequestRateLimiter
from .site import SiteTitle
from .store import Store
from .tools import DSpaceTools
from .writes import Actor, ItemEdit, NewValue, WriteTools

logger = logging.getLogger(__name__)

INSTRUCTIONS = """Tools for a DSpace institutional repository, used as the logged-in DSpace user:
results include only what this user may see and do. Start with `search` (Discovery full-text search
with filters) or `browse` (communities and collections). `get_item` gives metadata and files,
`get_full_text` the text extracted from an item's files. Objects can be given by UUID or handle.

Writing needs a connection authorized for "read and write" (scope dspace.write). Every write is
two steps: a preview tool returns the exact change and a confirm_token; show the preview to the
user and call the apply/submit tool with the token only after the user approves.
- Edit metadata: preview_metadata_edit (one or many items) -> apply_metadata_edit.
- New submission from a file: list_submission_collections -> describe_submission_form (fields,
  required ones, allowed values) -> read the file yourself and propose the metadata -> give the
  file as file_base64 (if you have the bytes), file_url, or create_upload_link (the user uploads it
  in the browser; use this when you cannot pass the raw file) -> prepare_submission -> show the
  preview -> submit_submission.
- get_history shows recorded writes (who, when, what changed). Nothing can be deleted with these tools."""

PUBLIC_INSTRUCTIONS = """Read-only tools for a DSpace institutional repository, without logging in: results include
only what DSpace shows to anonymous visitors (public items, communities, collections and files). Start
with `search` (Discovery full-text search with filters) or `browse` (communities and collections).
`get_item` gives metadata and files, `get_full_text` the text extracted from an item's public files.
Objects can be given by UUID or handle. Restricted items and files are reported as not found or not
public. Nothing can be changed here: editing and depositing need the logged-in connector ({url})."""
NOT_PUBLIC_MESSAGE = ("Not publicly available: {exc}. This connector is anonymous and sees only public "
                      "content; the logged-in connector ({url}) shows what the user may see.")

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
# Computes a change without writing it to DSpace.
PREVIEW = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
WRITE_DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False,
                                    openWorldHint=False)
WRITE_ADDITIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False,
                                 openWorldHint=False)
WRITE_FETCHES = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False,
                                openWorldHint=True)
READ_ONLY_MESSAGE = (
    "This connection is read-only (scope dspace.write not granted). To make changes, the user has to "
    "reconnect the DSpace connector and choose 'read and write' on the consent page."
)
OAUTH_PATHS = ("/authorize", "/token", "/register", "/revoke")
AS_METADATA = "/.well-known/oauth-authorization-server"


class SearchFilter(BaseModel):
    field: str = Field(description="Discovery filter name, e.g. author, subject, dateIssued, entityType, has_content_in_original_bundle")
    value: str = Field(description="Value, e.g. 'Smith, John' or for dateIssued '[2000 TO 2010]'")
    operator: Literal["equals", "contains", "authority", "notequals", "notcontains", "notauthority", "query"] = "equals"


def _relocate_oauth_routes(app: Starlette, prefix: str, auth: AuthSettings, resource_name: str
                           ) -> ProtectedResourceMetadataHandler:
    """The SDK mounts the OAuth endpoints at the app root (/authorize, ...), while the
    metadata advertises them below the issuer URL (/mcp/authorize). Move them there and
    serve the AS metadata at the RFC 8414 location for an issuer with a path.

    The protected resource metadata gets scopes_supported: the SDK would take it from
    required_scopes, which it also demands on every request (a read-only token must work),
    and the repository's name as resource_name. Returns its handler, whose metadata is
    replaced when the name changes."""
    routes = app.router.routes
    prm_path = urlparse(str(build_resource_metadata_url(auth.resource_server_url))).path
    prm = ProtectedResourceMetadataHandler(ProtectedResourceMetadata(
        resource=auth.resource_server_url, authorization_servers=[auth.issuer_url],
        scopes_supported=SCOPES, resource_name=resource_name,
    ))
    for i, route in enumerate(routes):
        if isinstance(route, Route) and route.path == prm_path:
            routes[i] = Route(prm_path, endpoint=cors_middleware(prm.handle, ["GET", "OPTIONS"]),
                              methods=["GET", "OPTIONS"])
    for i, route in enumerate(routes):
        if isinstance(route, Route) and route.path in OAUTH_PATHS:
            routes[i] = Route(prefix + route.path, endpoint=route.app, methods=list(route.methods or []))
    meta = next(r for r in routes if isinstance(r, Route) and r.path == AS_METADATA)
    for path in (AS_METADATA + prefix, prefix + AS_METADATA):
        routes.append(Route(path, endpoint=meta.app, methods=list(meta.methods or [])))
    return prm


def register_read_tools(server: MCPServer, tools: DSpaceTools, call: Callable[..., Awaitable[Any]]) -> None:
    """The read tools shared by the logged-in and the public endpoint. call(fn, *args) runs
    fn(token, *args) with the token of the connection (None on the public endpoint)."""

    @server.tool(annotations=READ_ONLY)
    async def search(
        query: Annotated[str, Field(description="Search terms (Solr syntax allowed); empty or '*' for everything")] = "",
        dso_type: Annotated[
            Literal["ITEM", "COLLECTION", "COMMUNITY"] | None, Field(description="Only objects of this type")
        ] = "ITEM",
        scope: Annotated[str | None, Field(description="UUID or handle of a community or collection to search in")] = None,
        filters: Annotated[list[SearchFilter] | None, Field(description="Discovery filters, combined with AND")] = None,
        sort: Annotated[str | None, Field(description="e.g. 'dc.date.issued,DESC' or 'dc.title,ASC'; default relevance")] = None,
        page: Annotated[int, Field(ge=0)] = 0,
        size: Annotated[int, Field(ge=1, le=100)] = 10,
        include_facets: Annotated[bool, Field(description="Also return facet counts (authors, subjects, dates...)")] = False,
    ) -> dict[str, Any]:
        """Search the repository (DSpace Discovery). Returns hits with title, authors, date,
        abstract snippet and UUIDs; use get_item for details."""
        flt = [f.model_dump() for f in filters or []]
        return await call(tools.search, query, dso_type, scope, flt, sort, page, size, include_facets)

    @server.tool(annotations=READ_ONLY)
    async def get_item(
        item: Annotated[str, Field(description="Item UUID, handle (123456789/42) or DSpace URL")],
        full_metadata: Annotated[bool, Field(description="Include provenance notes")] = False,
    ) -> dict[str, Any]:
        """An item's metadata, owning collection and files (bundles with bitstreams)."""
        return await call(tools.get_item, item, full_metadata)

    @server.tool(annotations=READ_ONLY)
    async def browse(
        community: Annotated[
            str | None, Field(description="Community UUID or handle; omit for the top-level communities")
        ] = None,
        page: Annotated[int, Field(ge=0)] = 0,
        size: Annotated[int, Field(ge=1, le=100)] = 50,
    ) -> dict[str, Any]:
        """Browse the hierarchy: top-level communities, or a community's sub-communities and collections."""
        return await call(tools.browse, community, page, size)

    @server.tool(annotations=READ_ONLY)
    async def get_full_text(
        id: Annotated[str, Field(description="Item UUID/handle, or the UUID of one of its files")],
        offset: Annotated[int, Field(ge=0, description="Character offset, to read long texts in parts")] = 0,
        max_chars: Annotated[int, Field(ge=100, le=200_000)] = 20_000,
    ) -> dict[str, Any]:
        """Full text extracted by DSpace from the item's files (the TEXT bundle)."""
        return await call(tools.full_text, id, offset, max_chars)


def set_server_title(server: MCPServer, title: str) -> None:
    """Change serverInfo.title of a running server (initialize and the 2026 serverInfo stamp).

    The SDK takes the title from the constructor only; it reads Server.title on every
    initialize, but caches the dump used for the _meta stamp, so that cache is dropped too."""
    lowlevel = server._lowlevel_server
    lowlevel.title = title
    lowlevel.__dict__.pop("_server_info_stamp_source", None)


class OAuthEndpointLimits:
    """ASGI middleware: per-address rate limits on the OAuth endpoints (/register, /authorize,
    /token) and a cap on the number of registered clients. The address is the one uvicorn
    reports (X-Forwarded-For from a trusted proxy)."""

    def __init__(self, app, prefix: str, store: Store, settings: Settings):
        self.app = app
        self.store = store
        self.settings = settings
        self.register_path = prefix + "/register"
        self.limits = {
            prefix + "/" + name: RequestRateLimiter(*getattr(settings, f"rate_{name}"))
            for name in ("register", "authorize", "token")
        }

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or scope["path"] not in self.limits:
            return await self.app(scope, receive, send)
        client = scope.get("client")
        ip = client[0] if client else None
        wait = self.limits[scope["path"]].hit(ip)
        if wait:
            logger.warning("Rate limit on %s for %s, retry in %d s", scope["path"], ip, wait)
            response = JSONResponse(
                {"error": "too_many_requests", "error_description": f"Too many requests; retry in {wait} s"},
                status_code=429, headers={"Retry-After": str(wait)})
            return await response(scope, receive, send)
        if scope["path"] == self.register_path and scope["method"] == "POST" and not self._room_for_client():
            logger.warning("Client registration refused: %d clients registered (MCP_MAX_CLIENTS)",
                           self.settings.max_clients)
            response = JSONResponse(
                {"error": "temporarily_unavailable", "error_description": "Too many registered clients"},
                status_code=503, headers={"Retry-After": "3600"})
            return await response(scope, receive, send)
        return await self.app(scope, receive, send)

    def _room_for_client(self) -> bool:
        if self.settings.max_clients <= 0 or self.store.count_clients() < self.settings.max_clients:
            return True
        self.store.cleanup_clients(self.settings.client_unused_ttl, self.settings.client_idle_ttl)
        return self.store.count_clients() < self.settings.max_clients


class PublicEndpointLimits:
    """ASGI middleware: rate limits on the anonymous endpoint, per client address and in total
    (the address as uvicorn reports it, X-Forwarded-For from a trusted proxy)."""

    def __init__(self, app, path: str, settings: Settings):
        self.app = app
        self.path = path
        self.per_ip = RequestRateLimiter(*settings.rate_public)
        self.total = RequestRateLimiter(*settings.rate_public_total)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or scope["path"].rstrip("/") != self.path or scope["method"] == "OPTIONS":
            return await self.app(scope, receive, send)
        client = scope.get("client")
        ip = client[0] if client else None
        wait = self.per_ip.hit(ip) or self.total.hit("*")
        if wait:
            logger.warning("Rate limit on the public endpoint for %s, retry in %d s", ip, wait)
            response = JSONResponse(
                {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32000, "message": f"Too many requests; retry in {wait} s"}},
                status_code=429, headers={"Retry-After": str(wait)})
            return await response(scope, receive, send)
        return await self.app(scope, receive, send)


def create_app(settings: Settings, dspace: DSpaceClient | None = None) -> Starlette:
    cipher = TokenCipher.from_config(settings.secret_key, settings.secret_key_previous, settings.key_file)
    store = Store(settings.db_path, cipher)
    migrated = store.migrate_tokens()
    if any(migrated.values()):
        logger.info("Stored DSpace tokens: %d encrypted with the current key, %d undecryptable (grants revoked)",
                    migrated["encrypted"], migrated["revoked"])
    dspace = dspace or DSpaceClient(settings.dspace_rest_url)
    site = SiteTitle(dspace, settings.server_title, settings.default_language)
    grants = GrantManager(store, dspace, settings)
    provider = DSpaceOAuthProvider(store, grants, settings)
    tools = DSpaceTools(dspace, settings.dspace_public_url)
    writes = WriteTools(dspace, store, settings, tools)
    pages = ConsentPages(store, dspace, provider, settings, site=site)
    uploads = UploadPages(store, settings, site=site)
    prefix = settings.path_prefix

    auth = AuthSettings(
        issuer_url=settings.mcp_public_url,
        resource_server_url=settings.mcp_public_url,
        client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=VALID_SCOPES,
                                                              default_scopes=SCOPES),
        revocation_options=RevocationOptions(enabled=True),
        validate_token_resource=True,
    )
    server = MCPServer(
        name="dspace",
        title=site.get(),
        instructions=INSTRUCTIONS,
        version=__version__,
        auth_server_provider=provider,
        auth=auth,
    )

    async def user_token() -> str:
        """The DSpace token of the grant behind the current MCP access token."""
        access = get_access_token()
        if not isinstance(access, DSpaceAccessToken):
            raise ToolError("Not authenticated")
        try:
            return await grants.dspace_token(access.grant_id)
        except GrantRevoked as exc:
            raise ToolError(f"DSpace session ended ({exc}). Reconnect the DSpace connector to log in again.") from None

    async def guarded(coro, public: bool = False) -> Any:
        """Await a tool implementation; DSpace and input errors become tool errors the model can act on.
        public: an anonymous call (public endpoint), where DSpace refusing means "not public"."""
        try:
            return await coro
        except DSpaceAuthError:
            raise ToolError("DSpace no longer accepts this session. Reconnect the DSpace connector to log in again.") from None
        except DSpaceNotFound as exc:
            if public:
                raise ToolError(f"Not found (or not public): {exc}") from None
            raise ToolError(f"Not found (or not visible to you): {exc}") from None
        except DSpaceError as exc:
            if public and exc.status in (401, 403):
                raise ToolError(NOT_PUBLIC_MESSAGE.format(exc=exc, url=settings.mcp_public_url)) from None
            if exc.status == 403:
                raise ToolError(f"DSpace refused: the user has no permission for this ({exc}).") from None
            if exc.status in (400, 422):
                raise ToolError(f"DSpace rejected the data as invalid ({exc}). Check field names and values "
                                "(describe_submission_form lists them).") from None
            if exc.status == 409:
                raise ToolError(f"Conflict: the object was changed meanwhile ({exc}). Read it again and make a "
                                "new preview.") from None
            raise ToolError(str(exc)) from None
        except ValueError as exc:
            raise ToolError(str(exc)) from None
        except httpx.HTTPError as exc:
            logger.warning("DSpace request failed: %r", exc)
            raise ToolError("DSpace is not reachable right now.") from None

    async def call(coro_fn, *args) -> Any:
        token = await user_token()
        return await guarded(coro_fn(token, *args))

    async def current_actor(write: bool) -> Actor:
        access = get_access_token()
        if not isinstance(access, DSpaceAccessToken):
            raise ToolError("Not authenticated")
        if write and not can_write(access.scopes):
            raise ToolError(READ_ONLY_MESSAGE)
        token = await user_token()
        grant = store.get_grant(access.grant_id)
        client = store.get_client(access.client_id) or {}
        return Actor(grant_id=access.grant_id, token=token, eperson_id=grant.eperson_id, email=grant.email,
                     name=grant.name, client_id=access.client_id, client_name=client.get("client_name"))

    async def write_call(coro_fn, *args) -> Any:
        actor = await current_actor(write=True)
        return await guarded(coro_fn(actor, *args))

    @server.tool(annotations=READ_ONLY)
    async def whoami() -> dict[str, Any]:
        """The DSpace user this connector acts as (name, e-mail, groups)."""
        return await call(tools.whoami)

    register_read_tools(server, tools, call)

    public_server = None
    if settings.public:
        # A second MCP server without OAuth: the same read tools, every DSpace call anonymous.
        public_server = MCPServer(
            name="dspace-public",
            title=site.get(),
            instructions=PUBLIC_INSTRUCTIONS.format(url=settings.mcp_public_url),
            version=__version__,
        )

        async def public_call(coro_fn, *args) -> Any:
            return await guarded(coro_fn(None, *args), public=True)

        register_read_tools(public_server, tools, public_call)

    # --- Writes -------------------------------------------------------------

    @server.tool(annotations=PREVIEW)
    async def preview_metadata_edit(
        edits: Annotated[list[ItemEdit], Field(min_length=1, max_length=100,
                                               description="Items and their changes; up to 100 items")],
    ) -> dict[str, Any]:
        """Preview metadata changes of one or more items (nothing is written). Each change adds, replaces
        or removes a value of a field; select the value to replace/remove by old_value (every exact match)
        or position. Returns the before/after diff per item and a confirm_token for apply_metadata_edit.
        Items that cannot be changed as asked are listed under skipped. Needs write access."""
        return await write_call(writes.preview_edit, edits)

    @server.tool(annotations=WRITE_DESTRUCTIVE)
    async def apply_metadata_edit(
        confirm_token: Annotated[str, Field(description="confirm_token from preview_metadata_edit")],
    ) -> dict[str, Any]:
        """Write the previewed metadata changes to DSpace. Call only after the user has seen the preview and
        approved it. Items changed by someone else since the preview are not touched (result: conflict).
        Every write is recorded in the history."""
        return await write_call(writes.apply_edit, confirm_token)

    @server.tool(annotations=READ_ONLY)
    async def list_submission_collections(
        query: Annotated[str | None, Field(description="Filter by collection name")] = None,
        page: Annotated[int, Field(ge=0)] = 0,
        size: Annotated[int, Field(ge=1, le=100)] = 50,
    ) -> dict[str, Any]:
        """Collections the user may submit new items to."""
        return await call(writes.list_collections, query, page, size)

    @server.tool(annotations=READ_ONLY)
    async def describe_submission_form(
        collection: Annotated[str, Field(description="Collection UUID or handle")],
    ) -> dict[str, Any]:
        """The submission form of a collection: metadata fields with labels, required flags, input types,
        hints and allowed values. Use it to propose metadata for prepare_submission."""
        return await call(writes.describe_form, collection)

    @server.tool(annotations=WRITE_ADDITIVE)
    async def create_upload_link() -> dict[str, Any]:
        """A one-time link (valid about 30 minutes) where the user uploads a file in the browser, for
        clients that cannot pass the raw file bytes (e.g. Claude.ai with a PDF attached to the chat).
        Then call prepare_submission with the returned upload_id. Needs write access."""
        actor = await current_actor(write=True)
        return writes.create_upload_link(actor)

    @server.tool(annotations=WRITE_FETCHES)
    async def prepare_submission(
        metadata: Annotated[list[NewValue], Field(
            description="Metadata of the new item, one entry per value (repeat a field for several authors); "
            "fields from describe_submission_form. With workspace_item, the given fields replace the draft's.")],
        collection: Annotated[str | None, Field(description="Collection UUID or handle (new submission)")] = None,
        workspace_item: Annotated[int | None, Field(
            description="Id of a draft made by an earlier prepare_submission, to correct or complete it")] = None,
        file_base64: Annotated[str | None, Field(description="The file, base64-encoded (small files only)")] = None,
        file_url: Annotated[str | None, Field(description="Public http(s) URL to fetch the file from")] = None,
        upload_id: Annotated[str | None, Field(description="upload_id from create_upload_link")] = None,
        file_name: Annotated[str | None, Field(description="File name, e.g. article.pdf")] = None,
        mimetype: Annotated[str | None, Field(description="MIME type, guessed from the name if omitted")] = None,
    ) -> dict[str, Any]:
        """Create (or update) a draft submission in the user's DSpace workspace: set the metadata and attach
        the file (give one of file_base64, file_url, upload_id). Nothing is submitted: returns a preview with
        DSpace's validation errors, the license excerpt and a confirm_token for submit_submission."""
        return await write_call(writes.prepare_submission, collection, workspace_item, metadata, file_base64,
                                file_url, upload_id, file_name, mimetype)

    @server.tool(annotations=WRITE_ADDITIVE)
    async def submit_submission(
        confirm_token: Annotated[str, Field(description="confirm_token from prepare_submission")],
    ) -> dict[str, Any]:
        """Accept the collection's deposit license on the user's behalf and submit the draft: it goes to the
        review workflow, or is published at once if the collection has none. Call only after the user has
        approved the preview."""
        return await write_call(writes.submit, confirm_token)

    @server.tool(annotations=READ_ONLY)
    async def get_history(
        item: Annotated[str | None, Field(description="Item UUID or handle; omit for recent changes")] = None,
        since: Annotated[str | None, Field(description="Only entries since this ISO date/time")] = None,
        include_metadata: Annotated[bool, Field(description="Include the full metadata before and after")] = False,
        limit: Annotated[int, Field(ge=1, le=200)] = 30,
        offset: Annotated[int, Field(ge=0)] = 0,
    ) -> dict[str, Any]:
        """History of writes made through this MCP server (newest first): time, user, AI client, tool, item,
        diff, result. Administrators see everyone's changes, other users their own."""
        actor = await current_actor(write=False)
        return await guarded(writes.history(actor, item, limit, offset, since, include_metadata))

    @server.custom_route(prefix + "/upload/{token}", methods=["GET", "POST"])
    async def upload(request: Request):
        return await uploads.handle(request)

    @server.custom_route(prefix + "/consent", methods=["GET", "POST"])
    async def consent(request: Request):
        return await pages.consent(request)

    @server.custom_route(prefix + "/login", methods=["POST"])
    async def login(request: Request):
        return await pages.login(request)

    @server.custom_route(prefix + "/login/second-step", methods=["POST"])
    async def second_step(request: Request):
        return await pages.second_step(request)

    @server.custom_route(prefix + "/two-factor.js", methods=["GET"])
    async def two_factor_js(request: Request):
        return pages.script()

    async def healthz(request: Request):
        return JSONResponse({"ok": True, "version": __version__, "public": settings.public})

    # /healthz for the container health check (not routed by the proxy), /mcp/healthz from outside.
    server.custom_route("/healthz", methods=["GET"])(healthz)
    server.custom_route(prefix + "/healthz", methods=["GET"])(healthz)

    app = server.streamable_http_app(
        streamable_http_path=prefix,
        stateless_http=True,
        json_response=True,
        host=settings.host,
        # Room for a file_base64 argument (base64 is 4/3 of the file) plus the rest of the request.
        max_request_body_size=settings.max_base64_bytes * 4 // 3 + 1024 * 1024,
    )
    prm = _relocate_oauth_routes(app, prefix, auth, site.get())
    lifespans = [app.router.lifespan_context]
    if public_server:
        public_app = public_server.streamable_http_app(
            streamable_http_path=settings.public_path,
            stateless_http=True,
            json_response=True,
            host=settings.host,
        )
        # Only its MCP route: no OAuth routes, no custom routes (they belong to the main server).
        public_route = next(r for r in public_app.router.routes
                            if isinstance(r, Route) and r.path == settings.public_path)
        app.router.routes.insert(0, public_route)
        lifespans.append(public_app.router.lifespan_context)

    def title_changed(title: str) -> None:
        set_server_title(server, title)
        if public_server:
            set_server_title(public_server, title)
        prm.metadata = prm.metadata.model_copy(update={"resource_name": title})

    site.on_change = title_changed
    app.add_middleware(OAuthEndpointLimits, prefix=prefix, store=store, settings=settings)
    if public_server:
        app.add_middleware(PublicEndpointLimits, path=settings.public_path, settings=settings)

    async def clean_uploads() -> None:
        """Delete files of expired or used upload links."""
        while True:
            try:
                for row in store.expired_uploads():
                    try:
                        os.unlink(row["path"])
                    except FileNotFoundError:
                        pass  # already gone
                    store.clear_upload_path(row["id"])
            except Exception:
                # Keep the loop alive; a failed pass is retried on the next one.
                logger.exception("Cleaning up upload files failed")
            await asyncio.sleep(settings.renew_interval)

    @contextlib.asynccontextmanager
    async def lifespan(a: Starlette):
        async with contextlib.AsyncExitStack() as stack:
            for inner in lifespans:
                await stack.enter_async_context(inner(a))
            tasks = [asyncio.create_task(grants.run_forever()), asyncio.create_task(clean_uploads()),
                     asyncio.create_task(site.run_forever())]
            try:
                yield
            finally:
                for task in tasks:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                await dspace.aclose()

    app.router.lifespan_context = lifespan
    app.state.store = store
    app.state.grants = grants
    app.state.consent_pages = pages
    app.state.site = site
    app.state.mcp_server = server
    app.state.public_server = public_server
    return app


SECRET_PATH_RE = re.compile(r"(/upload/)[^/?\s\"]+")


class RedactSecretPaths(logging.Filter):
    """Keep the secret of one-time upload links out of the access log."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(SECRET_PATH_RE.sub(r"\1<redacted>", a) if isinstance(a, str) else a
                                for a in record.args)
        return True


def main() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("uvicorn.access").addFilter(RedactSecretPaths())
    settings = Settings.from_env()
    logger.info("DSpace MCP %s at %s, DSpace REST %s", __version__, settings.mcp_public_url, settings.dspace_rest_url)
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        proxy_headers=True,
        forwarded_allow_ips=settings.forwarded_allow_ips,
        log_level="info",
    )


if __name__ == "__main__":
    main()
