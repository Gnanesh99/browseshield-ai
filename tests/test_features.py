"""Parity tests: ml/features.py must give the same numbers as extension/features.js.

Run from the repo root: python -m pytest tests/
"""

import json
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ml"))

import features  # noqa: E402  (ml/features.py)

FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "url_cases.json").read_text(encoding="utf-8"))


def _js_constant(name):
    """Read a constant list or string out of extension/features.js."""
    js = (ROOT / "extension" / "features.js").read_text(encoding="utf-8")
    body = re.search(r"const " + name + r" = (\[.*?\]|\".*?\");", js, re.S).group(1)
    return json.loads(re.sub(r",\s*\]", "]", body))


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["name"] for c in FIXTURE["cases"]])
def test_fixture_case(case):
    actual = features.extract_url_features(case["url"])
    assert list(actual) == FIXTURE["feature_names"]
    assert actual == case["expected"]


def test_feature_names_match_fixture():
    assert features.FEATURE_NAMES == FIXTURE["feature_names"]


def test_constants_match_javascript():
    assert features.TWO_LEVEL_PUBLIC_SUFFIXES == _js_constant("TWO_LEVEL_PUBLIC_SUFFIXES")
    assert features.SUSPICIOUS_KEYWORDS == _js_constant("SUSPICIOUS_KEYWORDS")
    assert features.SPECIAL_CHARS == _js_constant("SPECIAL_CHARS")


def test_site_domain():
    assert features.site_domain("www.example.co.uk") == "example.co.uk"
    assert features.site_domain("mail.service.example.co.in") == "example.co.in"
    assert features.site_domain("WWW.Example.COM") == "example.com"
    assert features.site_domain("co.uk") == "co.uk"
    assert features.site_domain("192.168.1.10") == "192.168.1.10"


# Expected values written by hand from the WHATWG URL rules that Chrome follows.
NORMALIZE_CASES = [
    ("HTTP://WWW.Example.COM", "http://www.example.com/"),
    ("https://example.com:443/a", "https://example.com/a"),
    ("http://example.com:80/", "http://example.com/"),
    ("http://example.com:8080", "http://example.com:8080/"),
    ("https://example.com/a/./b/../c", "https://example.com/a/c"),
    ("https://example.com/a/b/..", "https://example.com/a/"),
    ("https://example.com/a b", "https://example.com/a%20b"),
    ("https://example.com/straße?q=ü#ä", "https://example.com/stra%C3%9Fe?q=%C3%BC#%C3%A4"),
    ("https://bücher.example/", "https://xn--bcher-kva.example/"),
    ("http://0x7f.0.0.1/", "http://127.0.0.1/"),
    ("http://2130706433/", "http://127.0.0.1/"),
    ("https:\\\\example.com\\a\\b", "https://example.com/a/b"),
    ("  https://example.com/x\n ", "https://example.com/x"),
    ("https://example.com?", "https://example.com/?"),
    ("https://example.com/?a='b'", "https://example.com/?a=%27b%27"),
    ("https://user@example.com/", "https://user@example.com/"),
    ("http://[2001:DB8:0:0:0:0:0:1]/", "http://[2001:db8::1]/"),
    ("https://example.com/%7Euser", "https://example.com/%7Euser"),
]


@pytest.mark.parametrize("raw,expected", NORMALIZE_CASES)
def test_normalize_url(raw, expected):
    assert features.normalize_url(raw) == expected


# Chromium also rejects these (checked with new URL() in Chromium).
@pytest.mark.parametrize("raw", ["ftp://example.com/", "mailto:a@b.example",
                                 "example.com/no-scheme", "http://example.com:99999/",
                                 "http://256.1.1.1/"])
def test_normalize_rejects(raw):
    assert features.normalize_url(raw) is None


def test_normalize_drops_space_in_host():
    # Chromium turns this into "http://exa%20mple.com/". We reject such hosts on
    # purpose, so these rare URLs are dropped from the dataset (docs/features.md 7).
    assert features.normalize_url("http://exa mple.com/") is None
