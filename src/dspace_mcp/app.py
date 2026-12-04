"""Assembles the MCP server: OAuth endpoints, consent pages and DSpace tools.

URL layout (public URL https://host/mcp; the app sees the full path, no prefix stripping):

    /mcp                                        MCP endpoint (Streamable HTTP, Bearer token)
    /mcp/authorize /token /register /revoke     OAuth endpoints (SDK)
    /mcp/consent /mcp/login                     consent page, fallback login form
    /.well-known/oauth-protected-resource/mcp   RFC 9728 metadata (SDK)
    /.well-known/oauth-authorization-server/mcp RFC 8414 metadata for issuer https://host/mcp
    /.well-known/oauth-authorization-server     same document, for clients that look at the root
    /mcp/.well-known/oauth-authorization-server same document, for clients that append to the issuer
    /healthz, /mcp/healthz                      liveness
"""

import asyncio
import contextlib
import logging
from typing import Annotated, Any, Literal

import httpx
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import __version__
from .config import Settings
from .dspace import DSpaceAuthError, DSpaceClient, DSpaceError, DSpaceNotFound
from .grants import GrantManager, GrantRevoked
from .pages import ConsentPages
from .provider import SCOPE, DSpaceAccessToken, DSpaceOAuthProvider
from .store import Store
from .tools import DSpaceTools

logger = logging.getLogger(__name__)

INSTRUCTIONS = """Tools for a DSpace institutional repository, used as the logged-in DSpace user:
results include only what this user may see. Start with `search` (Discovery full-text search
with filters) or `browse` (communities and collections). `get_item` gives metadata and files,
`get_full_text` the text extracted from an item's files. Objects can be given by UUID or handle."""

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
OAUTH_PATHS = ("/authorize", "/token", "/register", "/revoke")
AS_METADATA = "/.well-known/oauth-authorization-server"


class SearchFilter(BaseModel):
    field: str = Field(description="Discovery filter name, e.g. author, subject, dateIssued, entityType, has_content_in_original_bundle")
    value: str = Field(description="Value, e.g. 'Smith, John' or for dateIssued '[2000 TO 2010]'")
    operator: Literal["equals", "contains", "authority", "notequals", "notcontains", "notauthority", "query"] = "equals"


def _relocate_oauth_routes(app: Starlette, prefix: str) -> None:
    """The SDK mounts the OAuth endpoints at the app root (/authorize, ...), while the
    metadata advertises them below the issuer URL (/mcp/authorize). Move them there and
    serve the AS metadata at the RFC 8414 location for an issuer with a path."""
    routes = app.router.routes
    for i, route in enumerate(routes):
        if isinstance(route, Route) and route.path in OAUTH_PATHS:
            routes[i] = Route(prefix + route.path, endpoint=route.app, methods=list(route.methods or []))
    meta = next(r for r in routes if isinstance(r, Route) and r.path == AS_METADATA)
    for path in (AS_METADATA + prefix, prefix + AS_METADATA):
        routes.append(Route(path, endpoint=meta.app, methods=list(meta.methods or [])))


def create_app(settings: Settings) -> Starlette:
    store = Store(settings.db_path)
    dspace = DSpaceClient(settings.dspace_rest_url)
    grants = GrantManager(store, dspace, settings)
    provider = DSpaceOAuthProvider(store, grants, settings)
    tools = DSpaceTools(dspace, settings.dspace_public_url)
    pages = ConsentPages(store, dspace, provider, settings)
    prefix = settings.path_prefix

    auth = AuthSettings(
        issuer_url=settings.mcp_public_url,
        resource_server_url=settings.mcp_public_url,
        client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
        revocation_options=RevocationOptions(enabled=True),
        validate_token_resource=True,
    )
    server = MCPServer(
        name="dspace",
        title="DSpace repository",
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

    async def call(coro_fn, *args) -> Any:
        token = await user_token()
        try:
            return await coro_fn(token, *args)
        except DSpaceAuthError:
            raise ToolError("DSpace no longer accepts this session. Reconnect the DSpace connector to log in again.") from None
        except DSpaceNotFound as exc:
            raise ToolError(f"Not found (or not visible to you): {exc}") from None
        except DSpaceError as exc:
            raise ToolError(str(exc)) from None
        except ValueError as exc:
            raise ToolError(str(exc)) from None
        except httpx.HTTPError as exc:
            logger.warning("DSpace request failed: %r", exc)
            raise ToolError("DSpace is not reachable right now.") from None

    @server.tool(annotations=READ_ONLY)
    async def whoami() -> dict[str, Any]:
        """The DSpace user this connector acts as (name, e-mail, groups)."""
        return await call(tools.whoami)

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

    @server.custom_route(prefix + "/consent", methods=["GET", "POST"])
    async def consent(request: Request):
        return await pages.consent(request)

    @server.custom_route(prefix + "/login", methods=["POST"])
    async def login(request: Request):
        return await pages.login(request)

    async def healthz(request: Request):
        return JSONResponse({"ok": True, "version": __version__})

    # /healthz for the container health check (not routed by the proxy), /mcp/healthz from outside.
    server.custom_route("/healthz", methods=["GET"])(healthz)
    server.custom_route(prefix + "/healthz", methods=["GET"])(healthz)

    app = server.streamable_http_app(
        streamable_http_path=prefix,
        stateless_http=True,
        json_response=True,
        host=settings.host,
    )
    _relocate_oauth_routes(app, prefix)

    inner_lifespan = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(a: Starlette):
        async with inner_lifespan(a):
            task = asyncio.create_task(grants.run_forever())
            try:
                yield
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                await dspace.aclose()

    app.router.lifespan_context = lifespan
    app.state.store = store
    app.state.grants = grants
    return app


def main() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()
    logger.info("DSpace MCP %s at %s, DSpace REST %s", __version__, settings.mcp_public_url, settings.dspace_rest_url)
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        proxy_headers=True,
        forwarded_allow_ips="*",
        log_level="info",
    )


if __name__ == "__main__":
    main()
