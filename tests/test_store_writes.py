import time

import pytest

from dspace_mcp.store import Store

USER = {"uuid": "9cbeb54e-4750-463d-98a6-78754483ee59", "email": "a@b.c", "name": "A"}


@pytest.fixture
def store(settings):
    return Store(settings.db_path)


def test_confirmation_single_use_and_bound(store):
    token, _ = store.create_confirmation("g1", "edit", {"x": 1}, 60)
    with pytest.raises(LookupError, match="unknown"):
        store.use_confirmation(token, "g2", "edit")  # another connection
    with pytest.raises(LookupError, match="unknown"):
        store.use_confirmation(token, "g1", "submit")  # another kind of preview
    assert store.use_confirmation(token, "g1", "edit") == {"x": 1}
    with pytest.raises(LookupError, match="already used"):
        store.use_confirmation(token, "g1", "edit")


def test_confirmation_expires(store):
    token, _ = store.create_confirmation("g1", "edit", {}, -1)
    with pytest.raises(LookupError, match="expired"):
        store.use_confirmation(token, "g1", "edit")


def test_upload_lifecycle(store):
    upload_id, token, expires = store.create_upload("g1", 1800)
    assert expires > time.time() + 1700
    row = store.get_upload_by_token(token)
    assert row["id"] == upload_id and row["grant_id"] == "g1" and not row["uploaded"]
    assert store.get_upload_by_token("guess") is None
    store.set_upload_file(upload_id, "/tmp/x", "a.pdf", "application/pdf", 10)
    assert store.get_upload(upload_id)["name"] == "a.pdf"
    assert store.expired_uploads() == []
    assert store.consume_upload(upload_id) and not store.consume_upload(upload_id)
    assert [r["id"] for r in store.expired_uploads()] == [upload_id]
    store.clear_upload_path(upload_id)
    assert store.expired_uploads() == []


def test_audit_and_history(store):
    a = store.audit(eperson_id="u1", email="a@b.c", tool="apply_metadata_edit", item_uuid="i1", result="ok",
                    before={"dc.title": [{"value": "A"}]}, after={"dc.title": [{"value": "B"}]},
                    diff=[{"field": "dc.title", "before": ["A"], "after": ["B"]}])
    store.audit(eperson_id="u2", tool="submit_submission", item_uuid="i2", result="ok")
    store.audit(eperson_id="u1", tool="apply_metadata_edit", item_uuid="i2", result="conflict", error="changed")
    assert [r["id"] for r in store.history()] == [a + 2, a + 1, a]
    mine = store.history(eperson_id="u1")
    assert [r["item_uuid"] for r in mine] == ["i2", "i1"]
    first = store.history(item_uuid="i1")[0]
    assert first["before"]["dc.title"][0]["value"] == "A" and first["diff"][0]["after"] == ["B"]
    assert store.history(since=time.time() + 10) == []
    assert len(store.history(limit=1, offset=1)) == 1
