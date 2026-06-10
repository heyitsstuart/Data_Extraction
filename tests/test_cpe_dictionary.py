"""Tests for the NVD CPE dictionary client (HTTP mocked, no network)."""

from unittest.mock import Mock, patch

from src.extract import cpe_dictionary
from src.extract.cpe_dictionary import (
    fetch_cpe_dictionary_entry,
    harvest_cpe_names,
)


def _products(title="Apache Syncope", lang="en", deprecated=False):
    """A minimal NVD /cpes/2.0 response body for one product."""
    titles = [{"title": title, "lang": lang}] if title is not None else []
    return {"products": [{"cpe": {"titles": titles, "deprecated": deprecated}}]}


def test_fetch_parses_english_title_and_deprecation():
    with patch.object(cpe_dictionary, "_request_with_retry", return_value=_products()):
        entry = fetch_cpe_dictionary_entry("cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*")
    assert entry == {"title": "Apache Syncope", "deprecated": False}


def test_fetch_reports_deprecated_true():
    body = _products(title="Old Product", deprecated=True)
    with patch.object(cpe_dictionary, "_request_with_retry", return_value=body):
        entry = fetch_cpe_dictionary_entry("cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*")
    assert entry["deprecated"] is True
    assert entry["title"] == "Old Product"


def test_fetch_prefers_english_among_multiple_titles():
    body = {"products": [{"cpe": {"titles": [
        {"title": "Produit", "lang": "fr"},
        {"title": "Product", "lang": "en"},
    ], "deprecated": False}}]}
    with patch.object(cpe_dictionary, "_request_with_retry", return_value=body):
        entry = fetch_cpe_dictionary_entry("cpe:2.3:a:x:y:*:*:*:*:*:*:*:*")
    assert entry["title"] == "Product"


def test_fetch_returns_none_when_not_in_dictionary():
    with patch.object(cpe_dictionary, "_request_with_retry", return_value={"products": []}):
        assert fetch_cpe_dictionary_entry("cpe:2.3:a:nobody:nothing:*:*:*:*:*:*:*:*") is None


def test_fetch_handles_entry_with_no_title():
    body = _products(title=None)
    with patch.object(cpe_dictionary, "_request_with_retry", return_value=body):
        entry = fetch_cpe_dictionary_entry("cpe:2.3:a:x:y:*:*:*:*:*:*:*:*")
    assert entry == {"title": None, "deprecated": False}


def test_harvest_maps_dedups_and_skips_missing():
    name_a = "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*"
    name_b = "cpe:2.3:a:apache:tomcat:9.0:*:*:*:*:*:*:*"

    def fake_fetch(name):
        if name == name_a:
            return {"title": "Apache Syncope", "deprecated": False}
        if name == name_b:
            return None  # not in dictionary -> omitted
        raise AssertionError(f"unexpected name {name}")

    with patch.object(cpe_dictionary, "fetch_cpe_dictionary_entry", side_effect=fake_fetch):
        # name_a appears twice -> queried once; name_b omitted from result
        result = harvest_cpe_names([name_a, name_a, name_b])

    assert result == {name_a: {"title": "Apache Syncope", "deprecated": False}}


def test_harvest_skips_falsy_names():
    with patch.object(cpe_dictionary, "fetch_cpe_dictionary_entry") as m:
        assert harvest_cpe_names([None, ""]) == {}
        m.assert_not_called()


def test_fetch_uses_retry_backoff_on_429():
    # A 429 then a 200 exercises the shared _request_with_retry backoff path.
    resp_429 = Mock(status_code=429, headers={})
    resp_200 = Mock(status_code=200, headers={})
    resp_200.json.return_value = _products(title="Recovered")

    with patch("src.extract.cve_api.requests.get", side_effect=[resp_429, resp_200]) as get, \
            patch("src.extract.cve_api.time.sleep") as sleep, \
            patch("src.extract.cve_api._throttle"):  # isolate backoff from rate-limit pacing
        entry = fetch_cpe_dictionary_entry("cpe:2.3:a:x:y:*:*:*:*:*:*:*:*")

    assert entry["title"] == "Recovered"
    assert get.call_count == 2       # retried once after the 429
    assert sleep.call_count == 1     # backed off before the retry
