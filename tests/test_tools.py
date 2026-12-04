import pytest

from dspace_mcp.tools import compact_metadata, format_bundles, format_search, parse_object_id

UUID = "0f3d2a64-1c2b-4c55-9a1e-2b9a9f6c1d10"
PUBLIC = "https://repo.example.org"


def mv(*values):
    return [{"value": v, "language": None, "authority": None, "confidence": -1, "place": i} for i, v in enumerate(values)]


def test_compact_metadata():
    md = {
        "dc.title": mv("A title"),
        "dc.contributor.author": mv("Doe, J.", "Roe, R."),
        "dc.description.provenance": mv("Submitted by ..."),
        "dc.subject": mv(""),
    }
    assert compact_metadata(md) == {"dc.contributor.author": ["Doe, J.", "Roe, R."], "dc.title": "A title"}
    assert "dc.description.provenance" in compact_metadata(md, ())


@pytest.mark.parametrize(
    "value,expected",
    [
        (UUID, ("uuid", UUID)),
        (UUID.upper(), ("uuid", UUID)),
        (f"{PUBLIC}/items/{UUID}", ("uuid", UUID)),
        ("123456789/42", ("handle", "123456789/42")),
        ("hdl:123456789/42", ("handle", "123456789/42")),
        ("https://hdl.handle.net/11089/1234", ("handle", "11089/1234")),
        (f"{PUBLIC}/handle/123456789/42", ("handle", "123456789/42")),
    ],
)
def test_parse_object_id(value, expected):
    assert parse_object_id(value) == expected


def test_parse_object_id_rejects():
    with pytest.raises(ValueError):
        parse_object_id("hello")


def test_format_search():
    data = {
        "_embedded": {
            "searchResult": {
                "page": {"number": 0, "size": 10, "totalPages": 1, "totalElements": 1},
                "_embedded": {
                    "objects": [
                        {
                            "hitHighlights": {"dc.title": ["<em>Cats</em> and dogs"]},
                            "_embedded": {
                                "indexableObject": {
                                    "type": "item",
                                    "uuid": UUID,
                                    "name": "Cats and dogs",
                                    "handle": "123456789/42",
                                    "metadata": {
                                        "dc.title": mv("Cats and dogs"),
                                        "dc.contributor.author": mv("Doe, J."),
                                        "dc.date.issued": mv("2020"),
                                        "dc.description.abstract": mv("x" * 900),
                                    },
                                }
                            },
                        }
                    ]
                },
            },
            "facets": [{"name": "author", "_embedded": {"values": [{"label": "Doe, J.", "count": 1}]}}],
        }
    }
    out = format_search(PUBLIC, data, include_facets=True)
    assert out["total"] == 1
    hit = out["results"][0]
    assert hit["authors"] == ["Doe, J."] and hit["date"] == "2020"
    assert hit["url"] == f"{PUBLIC}/items/{UUID}"
    assert len(hit["abstract"]) == 501
    assert out["facets"] == {"author": [{"value": "Doe, J.", "count": 1}]}
    assert "facets" not in format_search(PUBLIC, data, include_facets=False)


def test_format_bundles():
    data = {
        "_embedded": {
            "bundles": [
                {
                    "name": "ORIGINAL",
                    "_embedded": {
                        "bitstreams": {
                            "_embedded": {
                                "bitstreams": [
                                    {
                                        "uuid": UUID,
                                        "name": "paper.pdf",
                                        "sizeBytes": 1000,
                                        "metadata": {},
                                        "_embedded": {"format": {"mimetype": "application/pdf"}},
                                    }
                                ]
                            }
                        }
                    },
                }
            ]
        }
    }
    [bundle] = format_bundles(PUBLIC, data)
    assert bundle["name"] == "ORIGINAL"
    assert bundle["files"][0] == {
        "uuid": UUID,
        "name": "paper.pdf",
        "size": 1000,
        "mimetype": "application/pdf",
        "download": f"{PUBLIC}/bitstreams/{UUID}/download",
    }
