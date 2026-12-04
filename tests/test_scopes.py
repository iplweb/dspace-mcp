import time

import pytest
from mcp.server.auth.provider import AuthorizationParams

from dspace_mcp.grants import GrantManager
from dspace_mcp.provider import (
    LEGACY_SCOPE,
    SCOPE_READ,
    SCOPE_WRITE,
    DSpaceOAuthProvider,
    can_write,
    granted_scopes,
    requested_write,
)
from dspace_mcp.store import Store

USER = {"uuid": "9cbeb54e-4750-463d-98a6-78754483ee59", "email": "a@b.c", "name": "A"}


@pytest.mark.parametrize(
    "requested,write,expected",
    [
        (None, False, [SCOPE_READ]),
        (None, True, [SCOPE_READ, SCOPE_WRITE]),
        ([SCOPE_READ], True, [SCOPE_READ]),  # the client did not ask for write
        ([SCOPE_READ, SCOPE_WRITE], True, [SCOPE_READ, SCOPE_WRITE]),
        ([SCOPE_READ, SCOPE_WRITE], False, [SCOPE_READ]),
        ([LEGACY_SCOPE], True, [SCOPE_READ, SCOPE_WRITE]),
    ],
)
def test_granted_scopes(requested, write, expected):
    assert granted_scopes(requested, write) == expected


def test_can_write():
    assert can_write([SCOPE_READ, SCOPE_WRITE])
    assert not can_write([SCOPE_READ]) and not can_write([LEGACY_SCOPE]) and not can_write(None)
    assert requested_write(None) and not requested_write([SCOPE_READ])


async def test_old_client_may_ask_for_new_scopes(settings):
    store = Store(settings.db_path)
    provider = DSpaceOAuthProvider(store, GrantManager(store, None, settings), settings)
    store.save_client("c1", {"client_id": "c1", "redirect_uris": ["http://localhost/cb"], "scope": "dspace"})
    client = await provider.get_client("c1")
    assert client.validate_scope("dspace.read dspace.write") == [SCOPE_READ, SCOPE_WRITE]


async def test_code_carries_granted_scopes(settings):
    store = Store(settings.db_path)
    provider = DSpaceOAuthProvider(store, GrantManager(store, None, settings), settings)
    params = AuthorizationParams(
        state="s", scopes=[SCOPE_READ, SCOPE_WRITE], code_challenge="x" * 43,
        redirect_uri="http://localhost/cb", redirect_uri_provided_explicitly=True,
    )
    pending = {"client_id": "c1", "params": params.model_dump(mode="json")}
    code = provider.create_code(pending, USER, "jwt", time.time() + 1800, [SCOPE_READ])
    assert store.get_token(code, "code").scopes == [SCOPE_READ]
