import copy

import pytest

from dspace_mcp.dspace import DSpaceError, DSpaceNotFound
from dspace_mcp.metadata import MetadataChange
from dspace_mcp.store import Store
from dspace_mcp.tools import DSpaceTools
from dspace_mcp.writes import (
    Actor,
    ItemEdit,
    NewValue,
    WriteTools,
    check_submission_fields,
    parse_since,
    section_values,
    submission_ops,
)

I1 = "0f3d2a64-1c2b-4c55-9a1e-2b9a9f6c1d10"
I2 = "1f3d2a64-1c2b-4c55-9a1e-2b9a9f6c1d10"


def mv(*values):
    return [{"value": v, "language": None, "authority": None, "confidence": -1, "place": i}
            for i, v in enumerate(values)]


class FakeDSpace:
    """Items in memory; PATCH applies the remove/add operations the way DSpace does."""

    def __init__(self):
        self.items = {
            I1: {"uuid": I1, "name": "One", "handle": "1/1", "metadata": {
                "dc.title": mv("One"), "dc.contributor.author": mv("Smith, J.", "Doe, J.")}},
            I2: {"uuid": I2, "name": "Two", "handle": "1/2", "metadata": {
                "dc.title": mv("Two"), "dc.contributor.author": mv("Smith, J.")}},
        }
        self.patches = []
        self.fail = None

    async def get(self, path, token, params=None):
        uuid = path.rsplit("/", 1)[-1]
        if path.startswith("api/core/items/") and uuid in self.items:
            assert params == {"projection": "allLanguages"}
            return copy.deepcopy(self.items[uuid])
        raise DSpaceNotFound(f"{path}: not found", 404)

    async def patch(self, path, token, ops, params=None):
        if self.fail:
            raise self.fail
        uuid = path.rsplit("/", 1)[-1]
        self.patches.append((uuid, ops))
        md = self.items[uuid]["metadata"]
        for op in ops:
            field = op["path"].split("/")[2]
            if op["op"] == "remove":
                md.pop(field, None)
            else:
                md.setdefault(field, []).append({**op["value"], "place": len(md.get(field, []))})


@pytest.fixture
def env(settings):
    store = Store(settings.db_path)
    fake = FakeDSpace()
    writes = WriteTools(fake, store, settings, DSpaceTools(fake, settings.dspace_public_url))
    actor = Actor(grant_id="g1", token="jwt", eperson_id="u1", email="a@b.c", name="A B",
                  client_id="c1", client_name="Claude")
    return store, fake, writes, actor


def normalise_edit(item):
    return ItemEdit(item=item, changes=[MetadataChange(op="replace", field="dc.contributor.author",
                                                       old_value="Smith, J.", value="Smith, John")])


async def test_preview_does_not_write_and_apply_does(env):
    store, fake, writes, actor = env
    preview = await writes.preview_edit(actor, [normalise_edit(I1), normalise_edit(I2),
                                                ItemEdit(item="00000000-0000-0000-0000-000000000000",
                                                         changes=[MetadataChange(op="add", field="dc.subject",
                                                                                 value="x")])])
    assert fake.patches == []
    assert [p["item"] for p in preview["items"]] == [I1, I2]
    assert preview["items"][0]["diff"] == ["- dc.contributor.author: Smith, J.",
                                           "+ dc.contributor.author: Smith, John"]
    assert len(preview["skipped"]) == 1 and preview["confirm_token"]
    result = await writes.apply_edit(actor, preview["confirm_token"])
    assert result["summary"] == {"ok": 2, "conflict": 0, "error": 0}
    assert [v["value"] for v in fake.items[I1]["metadata"]["dc.contributor.author"]] == ["Smith, John", "Doe, J."]
    prov = fake.items[I1]["metadata"]["dc.description.provenance"][0]
    assert "by A B (a@b.c) using Claude" in prov["value"] and prov["language"] == "en"
    hist = store.history(item_uuid=I1)
    assert hist[0]["result"] == "ok" and hist[0]["client_name"] == "Claude"
    assert hist[0]["before"]["dc.contributor.author"][0]["value"] == "Smith, J."
    assert hist[0]["after"]["dc.contributor.author"][0]["value"] == "Smith, John"
    with pytest.raises(ValueError, match="already used"):
        await writes.apply_edit(actor, preview["confirm_token"])


async def test_apply_needs_the_same_grant(env):
    store, fake, writes, actor = env
    preview = await writes.preview_edit(actor, [normalise_edit(I1)])
    other = Actor(**{**actor.__dict__, "grant_id": "g2"})
    with pytest.raises(ValueError, match="unknown confirmation token"):
        await writes.apply_edit(other, preview["confirm_token"])


async def test_conflict_when_item_changed(env):
    store, fake, writes, actor = env
    preview = await writes.preview_edit(actor, [normalise_edit(I1), normalise_edit(I2)])
    fake.items[I1]["metadata"]["dc.contributor.author"][0]["value"] = "Smith, Jan"
    fake.items[I2]["metadata"]["dc.title"] = mv("Two (changed)")  # another field: no conflict
    result = await writes.apply_edit(actor, preview["confirm_token"])
    assert [r["result"] for r in result["results"]] == ["conflict", "ok"]
    assert [p[0] for p in fake.patches] == [I2]
    assert store.history(item_uuid=I1)[0]["result"] == "conflict"


async def test_dspace_error_is_recorded(env, settings):
    store, fake, writes, actor = env
    preview = await writes.preview_edit(actor, [normalise_edit(I1)])
    fake.fail = DSpaceError("api/core/items: access denied by DSpace", 403)
    result = await writes.apply_edit(actor, preview["confirm_token"])
    assert result["results"][0]["result"] == "error" and "denied" in result["results"][0]["error"]
    assert store.history(item_uuid=I1)[0]["error"].endswith("access denied by DSpace")


async def test_preview_nothing_to_change(env):
    store, fake, writes, actor = env
    edit = ItemEdit(item=I1, changes=[MetadataChange(op="replace", field="dc.title", value="One")])
    preview = await writes.preview_edit(actor, [edit])
    assert "confirm_token" not in preview and preview["unchanged"][0]["item"] == I1


def test_submission_ops():
    sections = {"page1": {"dc.title": [{"value": "Old"}]}, "page2": {}}
    values = [NewValue(field="dc.title", value="New", language="en"),
              NewValue(field="dc.contributor.author", value="A"), NewValue(field="dc.contributor.author", value="B"),
              NewValue(field="dc.subject", value="s")]
    where = {"dc.title": "page1", "dc.contributor.author": "page1", "dc.subject": "page2"}
    assert submission_ops(values, where, sections) == [
        {"op": "remove", "path": "/sections/page1/dc.title"},
        {"op": "add", "path": "/sections/page1/dc.title", "value": [{"value": "New", "language": "en"}]},
        {"op": "add", "path": "/sections/page1/dc.contributor.author", "value": [{"value": "A"}, {"value": "B"}]},
        {"op": "add", "path": "/sections/page2/dc.subject", "value": [{"value": "s"}]},
    ]


def test_check_submission_fields():
    where = {"dc.title": "p"}
    check_submission_fields([NewValue(field="dc.title", value="x")], where)
    with pytest.raises(ValueError, match="dc.bogus"):
        check_submission_fields([NewValue(field="dc.bogus", value="x")], where)
    with pytest.raises(ValueError, match="empty value"):
        check_submission_fields([NewValue(field="dc.title", value=" ")], where)


def test_section_values():
    sections = {
        "license": {"url": None, "granted": False},
        "upload": {"primary": None, "files": []},
        "collection": "uuid",
        "page1": {"dc.title": [{"value": "x"}]},
    }
    assert section_values(sections) == {"page1": {"dc.title": [{"value": "x"}]}}


def test_field_sections():
    forms = [{"section": "p1", "form": {"rows": [{"fields": [{"selectableMetadata": [
        {"metadata": "dc.identifier.issn"}, {"metadata": "dc.identifier.isbn"}]}]}]}},
             {"section": "p2", "form": {"rows": [{"fields": [{"selectableMetadata": [{"metadata": "dc.subject"}]}]}]}}]
    assert WriteTools.field_sections(forms) == {"dc.identifier.issn": "p1", "dc.identifier.isbn": "p1",
                                                "dc.subject": "p2"}


def test_parse_since():
    assert parse_since("2026-01-01") == parse_since("2026-01-01T00:00:00Z") == 1767225600
    with pytest.raises(ValueError):
        parse_since("yesterday")
