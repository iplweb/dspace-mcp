import pytest

from dspace_mcp.metadata import (
    ChangeError,
    MetadataChange,
    apply_changes,
    build_patch,
    diff,
    diff_lines,
    normalize,
    provenance_op,
)


def v(value, language=None, authority=None, confidence=-1):
    return {"value": value, "language": language, "authority": authority, "confidence": confidence}


def ch(**kw):
    return MetadataChange(**kw)


MD = {
    "dc.title": [v("Cats")],
    "dc.contributor.author": [v("Smith, J."), v("Doe, Jane"), v("Smith, J.")],
    "dc.subject": [v("cats", "en"), v("koty", "pl")],
}


def test_normalize_sorts_by_place_and_drops_empty():
    raw = {
        "dc.subject": [{"value": "b", "place": 1, "language": ""}, {"value": "a", "place": 0, "confidence": 600}],
        "dc.title": [{"value": None, "place": 0}],
    }
    assert normalize(raw) == {"dc.subject": [v("a"), v("b")]}


def test_add_appends_or_inserts():
    out = apply_changes(MD, [ch(op="add", field="dc.subject", value="pets", language="en")])
    assert out["dc.subject"][-1] == v("pets", "en")
    out = apply_changes(MD, [ch(op="add", field="dc.subject", value="first", position=0)])
    assert out["dc.subject"][0]["value"] == "first"
    out = apply_changes(MD, [ch(op="add", field="dc.description.abstract", value="New")])
    assert out["dc.description.abstract"] == [v("New")]
    assert MD["dc.subject"] == [v("cats", "en"), v("koty", "pl")], "input must not change"


def test_replace_by_old_value_hits_every_match():
    out = apply_changes(MD, [ch(op="replace", field="dc.contributor.author", old_value="Smith, J.", value="Smith, John")])
    assert [x["value"] for x in out["dc.contributor.author"]] == ["Smith, John", "Doe, Jane", "Smith, John"]


def test_replace_single_value_without_selector_and_language():
    out = apply_changes(MD, [ch(op="replace", field="dc.title", value="Dogs", language="en")])
    assert out["dc.title"] == [v("Dogs", "en")]
    out = apply_changes(MD, [ch(op="replace", field="dc.subject", position=1, value="kotki")])
    assert out["dc.subject"][1] == v("kotki", "pl"), "language kept when not given"
    out = apply_changes(MD, [ch(op="replace", field="dc.subject", position=1, value="kotki", language="")])
    assert out["dc.subject"][1] == v("kotki")


def test_replace_keeps_authority():
    md = {"dc.contributor.author": [v("Smith, J.", authority="orcid:1", confidence=600)]}
    out = apply_changes(md, [ch(op="replace", field="dc.contributor.author", value="Smith, John")])
    assert out["dc.contributor.author"] == [v("Smith, John", authority="orcid:1", confidence=600)]


@pytest.mark.parametrize(
    "change,message",
    [
        (dict(op="replace", field="dc.contributor.author", value="X"), "give old_value or position"),
        (dict(op="replace", field="dc.subject", old_value="dogs", value="X"), "no value 'dogs'"),
        (dict(op="remove", field="dc.subject", position=5), "no value at position 5"),
        (dict(op="remove", field="dc.subject", position=0, old_value="koty"), "not 'koty'"),
        (dict(op="remove", field="dc.subject"), "give old_value or position"),
        (dict(op="remove", field="dc.publisher", old_value="x"), "no value"),
        (dict(op="add", field="dc.subject"), "value is required"),
        (dict(op="replace", field="dc.title", value=""), "value is required"),
        (dict(op="add", field="dc.description.provenance", value="x"), "maintained by DSpace"),
        (dict(op="add", field="relation.isAuthorOfPublication", value="x"), "maintained by DSpace"),
        (dict(op="add", field="title", value="x"), "not a metadata field"),
    ],
)
def test_invalid_changes(change, message):
    with pytest.raises(ChangeError, match=message):
        apply_changes(MD, [ch(**change)])


def test_virtual_values_refused():
    md = {"dc.contributor.author": [v("Smith", authority="virtual::12", confidence=600)]}
    with pytest.raises(ChangeError, match="relationships"):
        apply_changes(md, [ch(op="add", field="dc.contributor.author", value="X")])


def test_remove_last_value_drops_field_and_changes_apply_in_order():
    out = apply_changes(MD, [
        ch(op="remove", field="dc.title", old_value="Cats"),
        ch(op="add", field="dc.title", value="Dogs"),
        ch(op="remove", field="dc.subject", old_value="cats"),
        ch(op="remove", field="dc.subject", position=0),
    ])
    assert out["dc.title"] == [v("Dogs")] and "dc.subject" not in out


def test_diff_and_lines():
    after = apply_changes(MD, [
        ch(op="replace", field="dc.title", value="Dogs"),
        ch(op="remove", field="dc.subject", old_value="koty"),
    ])
    d = diff(MD, after)
    assert d == [
        {"field": "dc.subject", "before": ["cats [en]", "koty [pl]"], "after": ["cats [en]"]},
        {"field": "dc.title", "before": ["Cats"], "after": ["Dogs"]},
    ]
    assert diff_lines(d) == ["- dc.subject: koty [pl]", "- dc.title: Cats", "+ dc.title: Dogs"]
    assert diff(MD, MD) == []


def test_build_patch_append_only():
    after = apply_changes(MD, [ch(op="add", field="dc.subject", value="pets", language="en")])
    assert build_patch(MD, after) == [
        {"op": "add", "path": "/metadata/dc.subject/-", "value": {"value": "pets", "language": "en"}}
    ]


def test_build_patch_rewrites_changed_field():
    md = {"dc.contributor.author": [v("A", authority="orcid:1", confidence=600), v("B")]}
    after = apply_changes(md, [ch(op="replace", field="dc.contributor.author", old_value="B", value="C")])
    assert build_patch(md, after) == [
        {"op": "remove", "path": "/metadata/dc.contributor.author"},
        {"op": "add", "path": "/metadata/dc.contributor.author/-",
         "value": {"value": "A", "authority": "orcid:1", "confidence": 600}},
        {"op": "add", "path": "/metadata/dc.contributor.author/-", "value": {"value": "C"}},
    ]


def test_build_patch_removes_and_creates_fields():
    after = apply_changes(MD, [
        ch(op="remove", field="dc.title", old_value="Cats"),
        ch(op="add", field="dc.publisher", value="P"),
    ])
    assert build_patch(MD, after) == [
        {"op": "add", "path": "/metadata/dc.publisher/-", "value": {"value": "P"}},
        {"op": "remove", "path": "/metadata/dc.title"},
    ]
    assert build_patch(MD, MD) == []


def test_provenance_op():
    op = provenance_op("Edited")
    assert op == {"op": "add", "path": "/metadata/dc.description.provenance/-",
                  "value": {"value": "Edited", "language": "en"}}
