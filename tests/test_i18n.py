import pytest

from dspace_mcp import i18n


@pytest.mark.parametrize(
    "accept,explicit,cookie,expected",
    [
        (None, None, None, "pl"),  # the default given below
        ("en-US,en;q=0.9", None, None, "en"),
        ("de-DE,de;q=0.9", None, None, "pl"),
        ("de,en;q=0.5,pl;q=0.8", None, None, "pl"),
        ("pl;q=0.3,en-GB;q=0.7", None, None, "en"),
        ("en", "pl", None, "pl"),
        ("en", None, "pl", "pl"),
        ("pl", "xx", "en", "en"),
        ("en;q=bad", None, None, "pl"),
    ],
)
def test_negotiate(accept, explicit, cookie, expected):
    assert i18n.negotiate(accept, explicit, cookie, default="pl") == expected


def test_negotiate_default():
    assert i18n.negotiate(None) == "en"
    assert i18n.negotiate("de", default="pl") == "pl"
    assert i18n.negotiate("de", default="xx") == "en"


def test_catalog_complete():
    assert set(i18n.CATALOG["pl"]) == set(i18n.CATALOG["en"])
    for lang in i18n.LANGUAGES:
        assert i18n.t(lang, "consent_h1", client="X").count("X") == 1


def test_helpers():
    assert i18n.other("pl") == "en" and i18n.other("en") == "pl"
    assert i18n.human_size(512) == "512 B" and i18n.human_size(10 * 1024 * 1024) == "10.0 MB"
