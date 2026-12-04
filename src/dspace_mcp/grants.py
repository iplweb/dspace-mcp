# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 IPLweb Michał Pasternak
"""Keeps the DSpace token of each grant alive.

DSpace 10.1 JWTs expire after jwt.login.token.expiration (30 min by default) and
there are no long-lived tokens. POST /api/authn/login with a valid Bearer token
returns a new token with a fresh expiry, so the server renews each grant's token
before it runs out: on use, and from a background task for idle grants.
Once a token has expired it cannot be renewed; the grant is revoked and the
client has to send the user through the authorization again.
"""

import asyncio
import logging
import time

import httpx

from .config import Settings
from .dspace import DSpaceAuthError, DSpaceClient, DSpaceError, jwt_claims
from .store import Grant, Store

logger = logging.getLogger(__name__)

# Treat a token as expired this many seconds early (clock skew, request latency).
EXPIRY_SKEW = 15


class GrantRevoked(Exception):
    """The grant is no longer usable; the user has to authorize the client again."""


def token_expiry(token: str) -> float:
    exp = jwt_claims(token).get("exp")
    if not isinstance(exp, (int, float)):
        raise DSpaceAuthError("DSpace token without exp")
    return float(exp)


class GrantManager:
    def __init__(self, store: Store, dspace: DSpaceClient, settings: Settings):
        self.store = store
        self.dspace = dspace
        self.settings = settings
        self._locks: dict[str, asyncio.Lock] = {}

    async def dspace_token(self, grant_id: str) -> str:
        """A DSpace token for the grant, renewed if it is close to expiry."""
        grant = self.store.get_grant(grant_id)
        if grant is None or grant.revoked:
            raise GrantRevoked(grant.revoke_reason if grant else "unknown grant")
        if not self._needs_renewal(grant):
            return grant.dspace_token
        lock = self._locks.setdefault(grant_id, asyncio.Lock())
        async with lock:
            grant = self.store.get_grant(grant_id)  # another task may have renewed it
            if grant is None or grant.revoked:
                raise GrantRevoked(grant.revoke_reason if grant else "unknown grant")
            if not self._needs_renewal(grant):
                return grant.dspace_token
            return await self._renew(grant)

    def _needs_renewal(self, grant: Grant) -> bool:
        return grant.dspace_exp - time.time() < self.settings.dspace_renew_margin

    async def _renew(self, grant: Grant) -> str:
        now = time.time()
        if grant.created + self.settings.grant_max_age < now:
            self.store.revoke_grant(grant.id, "grant reached its maximum age")
            raise GrantRevoked("grant reached its maximum age")
        if grant.dspace_exp - EXPIRY_SKEW < now:
            self.store.revoke_grant(grant.id, "DSpace session expired")
            raise GrantRevoked("DSpace session expired")
        try:
            token = await self.dspace.renew(grant.dspace_token)
            exp = token_expiry(token)
        except DSpaceAuthError:
            # DSpace no longer accepts the token, e.g. the user logged out (which
            # invalidates all of that user's tokens) or the account was disabled.
            self.store.revoke_grant(grant.id, "DSpace refused to renew the session")
            raise GrantRevoked("DSpace refused to renew the session") from None
        except (DSpaceError, httpx.HTTPError) as exc:
            # Transient (DSpace down, timeout): keep using the old token while it lasts.
            logger.warning("Renewing DSpace token of grant %s failed: %s", grant.id[:8], exc)
            return grant.dspace_token
        self.store.update_dspace_token(grant.id, token, exp)
        logger.info("Renewed DSpace token of grant %s (%s)", grant.id[:8], grant.email)
        return token

    async def renew_due(self) -> None:
        """One pass of the background task."""
        before = time.time() + self.settings.dspace_renew_margin + self.settings.renew_interval
        for grant in self.store.grants_to_renew(before):
            try:
                await self._renew_locked(grant.id)
            except GrantRevoked as exc:
                logger.info("Grant %s (%s) revoked: %s", grant.id[:8], grant.email, exc)
        expired = self.store.expire_unused_grants()
        if expired:
            logger.info("Revoked %d grant(s) without live tokens", expired)
        removed = self.store.cleanup_clients(self.settings.client_unused_ttl, self.settings.client_idle_ttl)
        if removed:
            logger.info("Removed %d unused OAuth client registration(s)", removed)

    async def _renew_locked(self, grant_id: str) -> None:
        lock = self._locks.setdefault(grant_id, asyncio.Lock())
        async with lock:
            grant = self.store.get_grant(grant_id)
            if grant and not grant.revoked:
                await self._renew(grant)

    async def run_forever(self) -> None:
        while True:
            try:
                await self.renew_due()
            except Exception:
                # Keep the loop alive; one bad pass must not stop renewals for good.
                logger.exception("Background renewal pass failed")
            await asyncio.sleep(self.settings.renew_interval)
