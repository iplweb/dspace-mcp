"""OAuth 2.1 authorization server for MCP clients, backed by DSpace logins.

The SDK (mcp.server.auth) implements the HTTP endpoints (metadata, /register,
/authorize, /token, /revoke) and the protocol checks (PKCE, redirect URIs, code
expiry). This provider stores the state and sends /authorize to our own consent
page (pages.py), where the user is identified through DSpace.
"""

import time
from typing import Any

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from .config import Settings
from .grants import GrantManager, GrantRevoked
from .store import CODE_TTL, Store

SCOPE = "dspace"


class DSpaceAuthorizationCode(AuthorizationCode):
    grant_id: str


class DSpaceRefreshToken(RefreshToken):
    grant_id: str


class DSpaceAccessToken(AccessToken):
    grant_id: str


def _same_resource(a: str, b: str) -> bool:
    return a.rstrip("/") == b.rstrip("/")


class DSpaceOAuthProvider:
    def __init__(self, store: Store, grants: GrantManager, settings: Settings):
        self.store = store
        self.grants = grants
        self.settings = settings

    # --- Clients (dynamic client registration) --------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        info = self.store.get_client(client_id)
        return OAuthClientInformationFull.model_validate(info) if info else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        self.store.save_client(client_info.client_id, client_info.model_dump(mode="json", exclude_none=True))

    # --- Authorization ------------------------------------------------------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and not _same_resource(params.resource, self.settings.mcp_public_url):
            raise AuthorizeError("invalid_target", f"unknown resource {params.resource}")
        pid = self.store.create_pending(client.client_id, params.model_dump(mode="json"))
        return f"{self.settings.mcp_public_url}/consent?req={pid}"

    def create_code(self, pending: dict[str, Any], user: dict[str, Any], dspace_token: str, dspace_exp: float) -> str:
        """Called by the consent page once the user has agreed."""
        params = AuthorizationParams.model_validate(pending["params"])
        grant_id = self.store.create_grant(pending["client_id"], user, dspace_token, dspace_exp)
        code, _ = self.store.issue(
            "code",
            grant_id,
            pending["client_id"],
            params.scopes or [SCOPE],
            params.resource or self.settings.mcp_public_url,
            CODE_TTL,
            extra={
                "code_challenge": params.code_challenge,
                "redirect_uri": str(params.redirect_uri),
                "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
                "subject": user["uuid"],
            },
        )
        return code

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> DSpaceAuthorizationCode | None:
        row = self.store.get_token(authorization_code, "code")
        if row is None or row.client_id != client.client_id:
            return None
        return DSpaceAuthorizationCode(
            code=authorization_code,
            scopes=row.scopes,
            expires_at=row.expires,
            client_id=row.client_id,
            code_challenge=row.extra["code_challenge"],
            redirect_uri=row.extra["redirect_uri"],
            redirect_uri_provided_explicitly=row.extra["redirect_uri_provided_explicitly"],
            resource=row.resource,
            subject=row.extra.get("subject"),
            grant_id=row.grant_id,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: DSpaceAuthorizationCode
    ) -> OAuthToken:
        if not self.store.revoke_token(authorization_code.code):
            # Used twice: per OAuth 2.1, revoke everything issued from this code.
            self.store.revoke_grant(authorization_code.grant_id, "authorization code reused")
            raise TokenError("invalid_grant", "authorization code already used")
        return self._issue_pair(
            authorization_code.grant_id, client.client_id, authorization_code.scopes, authorization_code.resource
        )

    def _issue_pair(self, grant_id: str, client_id: str, scopes: list[str], resource: str | None) -> OAuthToken:
        access, _ = self.store.issue("access", grant_id, client_id, scopes, resource, self.settings.access_token_ttl)
        refresh, _ = self.store.issue("refresh", grant_id, client_id, scopes, resource, self.settings.refresh_token_ttl)
        return OAuthToken(
            access_token=access,
            expires_in=self.settings.access_token_ttl,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )

    # --- Refresh ------------------------------------------------------------

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> DSpaceRefreshToken | None:
        row = self.store.get_token(refresh_token, "refresh")
        if row is None or row.client_id != client.client_id:
            return None
        return DSpaceRefreshToken(
            token=refresh_token,
            client_id=row.client_id,
            scopes=row.scopes,
            expires_at=int(row.expires),
            resource=row.resource,
            grant_id=row.grant_id,
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: DSpaceRefreshToken, scopes: list[str]
    ) -> OAuthToken:
        try:
            await self.grants.dspace_token(refresh_token.grant_id)
        except GrantRevoked as exc:
            raise TokenError("invalid_grant", f"DSpace session ended ({exc}); authorize again") from None
        # Rotate: the old refresh token is single-use.
        if not self.store.revoke_token(refresh_token.token):
            raise TokenError("invalid_grant", "refresh token already used")
        return self._issue_pair(refresh_token.grant_id, client.client_id, scopes or refresh_token.scopes,
                                refresh_token.resource)

    # --- Access tokens ------------------------------------------------------

    async def load_access_token(self, token: str) -> DSpaceAccessToken | None:
        row = self.store.get_token(token, "access")
        if row is None:
            return None
        try:
            # Renews the DSpace token if needed; a dead DSpace session makes the
            # bearer token invalid (HTTP 401), so the client refreshes or re-authorizes.
            await self.grants.dspace_token(row.grant_id)
        except GrantRevoked:
            return None
        grant = self.store.get_grant(row.grant_id)
        self.store.touch_grant(row.grant_id)
        return DSpaceAccessToken(
            token=token,
            client_id=row.client_id,
            scopes=row.scopes,
            expires_at=int(row.expires),
            resource=row.resource,
            subject=grant.eperson_id if grant else None,
            grant_id=row.grant_id,
        )

    async def revoke_token(self, token: DSpaceAccessToken | DSpaceRefreshToken) -> None:
        # Revoke the whole grant. The DSpace token is dropped, not logged out:
        # DSpace logout would end every session of the user, the UI's included.
        self.store.revoke_grant(token.grant_id, f"revoked by client at {time.strftime('%Y-%m-%d %H:%M:%S')}")
