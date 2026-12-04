import time

import httpx
import pytest

from dspace_mcp.dspace import DSpaceAuthError, DSpaceError
from dspace_mcp.grants import GrantManager, GrantRevoked
from dspace_mcp.provider import DSpaceOAuthProvider
from dspace_mcp.store import Store

from .conftest import make_jwt

USER = {"uuid": "9cbeb54e-4750-463d-98a6-78754483ee59", "email": "a@b.c", "name": "A"}


class FakeDSpace:
    def __init__(self, result="ok"):
        self.result = result
        self.renewals = 0

    async def renew(self, token):
        self.renewals += 1
        if self.result == "auth":
            raise DSpaceAuthError("refused", 401)
        if self.result == "down":
            raise httpx.ConnectError("down")
        if self.result == "error":
            raise DSpaceError("HTTP 500", 500)
        return make_jwt(time.time() + 1800)


def setup(settings, dspace_exp, result="ok"):
    store = Store(settings.db_path)
    fake = FakeDSpace(result)
    grants = GrantManager(store, fake, settings)
    gid = store.create_grant("client", USER, make_jwt(dspace_exp), dspace_exp)
    return store, fake, grants, gid


async def test_fresh_token_not_renewed(settings):
    store, fake, grants, gid = setup(settings, time.time() + 1500)
    assert await grants.dspace_token(gid) == store.get_grant(gid).dspace_token
    assert fake.renewals == 0


async def test_renewed_near_expiry(settings):
    store, fake, grants, gid = setup(settings, time.time() + 60)
    await grants.dspace_token(gid)
    assert fake.renewals == 1
    assert store.get_grant(gid).dspace_exp > time.time() + 1700


async def test_expired_token_revokes_grant(settings):
    store, fake, grants, gid = setup(settings, time.time() - 1)
    with pytest.raises(GrantRevoked):
        await grants.dspace_token(gid)
    assert fake.renewals == 0
    assert store.get_grant(gid).revoked


async def test_refused_renewal_revokes_grant(settings):
    store, fake, grants, gid = setup(settings, time.time() + 60, result="auth")
    with pytest.raises(GrantRevoked):
        await grants.dspace_token(gid)
    assert store.get_grant(gid).revoked and store.get_grant(gid).dspace_token == ""


@pytest.mark.parametrize("result", ["down", "error"])
async def test_transient_failure_keeps_old_token(settings, result):
    store, fake, grants, gid = setup(settings, time.time() + 60, result=result)
    old = store.get_grant(gid).dspace_token
    assert await grants.dspace_token(gid) == old
    assert not store.get_grant(gid).revoked


async def test_grant_max_age(settings):
    store, fake, grants, gid = setup(settings, time.time() + 60)
    store._exec("UPDATE grants SET created = ? WHERE id = ?", (time.time() - settings.grant_max_age - 1, gid))
    with pytest.raises(GrantRevoked):
        await grants.dspace_token(gid)


async def test_background_pass_renews_only_used_grants(settings):
    store, fake, grants, gid = setup(settings, time.time() + 60)
    await grants.renew_due()  # no live token yet: abandoned grant
    assert fake.renewals == 0
    gid2 = store.create_grant("client", USER, make_jwt(time.time() + 60), time.time() + 60)
    store.issue("refresh", gid2, "client", ["dspace"], None, 3600)
    await grants.renew_due()
    assert fake.renewals == 1


async def test_access_token_dies_with_dspace_session(settings):
    store, fake, grants, gid = setup(settings, time.time() + 1500)
    provider = DSpaceOAuthProvider(store, grants, settings)
    access, _ = store.issue("access", gid, "client", ["dspace"], settings.mcp_public_url, 3600)
    token = await provider.load_access_token(access)
    assert token.grant_id == gid and token.subject == USER["uuid"]
    store._exec("UPDATE grants SET dspace_exp = ? WHERE id = ?", (time.time() - 1, gid))
    assert await provider.load_access_token(access) is None
    assert await provider.load_access_token(access) is None
