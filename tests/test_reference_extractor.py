"""Offline tests for the reference extractor.

``extract_references`` maps raw NVD reference dicts to ``{url, source, tags}``
records, dropping entries with no url and defaulting source/tags.
"""

from src.transform.reference_extractor import extract_references


def test_maps_url_source_and_tags():
    refs = [
        {"url": "http://a/patch", "source": "nvd@nist.gov",
         "tags": ["Patch", "Vendor Advisory"]},
    ]
    assert extract_references(refs) == [
        {"url": "http://a/patch", "source": "nvd@nist.gov",
         "tags": ["Patch", "Vendor Advisory"]},
    ]


def test_missing_source_is_none_and_missing_tags_is_empty():
    assert extract_references([{"url": "http://a"}]) == [
        {"url": "http://a", "source": None, "tags": []},
    ]


def test_null_tags_normalizes_to_empty_list():
    # NVD occasionally omits tags as null rather than an empty array.
    assert extract_references([{"url": "http://a", "tags": None}])[0]["tags"] == []


def test_drops_references_without_a_url():
    refs = [{"source": "x", "tags": ["Patch"]}, {"url": "", "tags": []},
            {"url": "http://keep"}]
    assert [r["url"] for r in extract_references(refs)] == ["http://keep"]


def test_empty_and_none_input_yield_empty_list():
    assert extract_references([]) == []
    assert extract_references(None) == []


def test_preserves_order_and_does_not_alias_tags():
    src_tags = ["Exploit"]
    refs = [{"url": "http://1", "tags": src_tags}, {"url": "http://2", "tags": []}]
    out = extract_references(refs)
    assert [r["url"] for r in out] == ["http://1", "http://2"]
    # The record's tags must be a copy, not the caller's list.
    out[0]["tags"].append("Patch")
    assert src_tags == ["Exploit"]
