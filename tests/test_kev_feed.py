"""Tests for the CISA KEV feed client (HTTP mocked, no network) — issue 001."""

from unittest.mock import Mock, patch

from src.extract import kev_feed
from src.extract.kev_feed import fetch_kev_catalog


def _entry(cve_id="CVE-2021-27104", ransomware="Unknown", **overrides):
    """A representative CISA KEV vulnerability object."""
    base = {
        "cveID": cve_id,
        "vendorProject": "Accellion",
        "product": "FTA",
        "vulnerabilityName": "Accellion FTA OS Command Injection",
        "dateAdded": "2021-11-03",
        "shortDescription": "Accellion FTA contains an OS command injection vulnerability.",
        "requiredAction": "Apply updates per vendor instructions.",
        "dueDate": "2021-11-17",
        "knownRansomwareCampaignUse": ransomware,
    }
    base.update(overrides)
    return base


def _catalog(*entries):
    return {"title": "CISA Catalog", "count": len(entries), "vulnerabilities": list(entries)}


def test_parses_a_representative_entry():
    with patch.object(kev_feed, "_request_with_retry", return_value=_catalog(_entry())):
        records = fetch_kev_catalog()
    assert records == [{
        "cve_id": "CVE-2021-27104",
        "vendor_project": "Accellion",
        "product": "FTA",
        "vulnerability_name": "Accellion FTA OS Command Injection",
        "date_added": "2021-11-03",
        "short_description": "Accellion FTA contains an OS command injection vulnerability.",
        "required_action": "Apply updates per vendor instructions.",
        "due_date": "2021-11-17",
        "known_ransomware_use": False,
    }]


def test_known_ransomware_use_is_folded_to_boolean():
    body = _catalog(_entry(cve_id="CVE-2023-0001", ransomware="Known"),
                    _entry(cve_id="CVE-2023-0002", ransomware="Unknown"))
    with patch.object(kev_feed, "_request_with_retry", return_value=body):
        records = {r["cve_id"]: r["known_ransomware_use"] for r in fetch_kev_catalog()}
    assert records == {"CVE-2023-0001": True, "CVE-2023-0002": False}


def test_entry_without_cve_id_is_skipped():
    body = _catalog(_entry(), {"vendorProject": "x", "product": "y"})  # 2nd has no cveID
    with patch.object(kev_feed, "_request_with_retry", return_value=body):
        records = fetch_kev_catalog()
    assert len(records) == 1
    assert records[0]["cve_id"] == "CVE-2021-27104"


def test_empty_feed_yields_empty_list():
    for body in ({"vulnerabilities": []}, {}, None):
        with patch.object(kev_feed, "_request_with_retry", return_value=body):
            assert fetch_kev_catalog() == []


def test_blank_dates_become_none():
    body = _catalog(_entry(dateAdded="", dueDate=""))
    with patch.object(kev_feed, "_request_with_retry", return_value=body):
        record = fetch_kev_catalog()[0]
    assert record["date_added"] is None
    assert record["due_date"] is None


def test_fetch_retries_on_transient_failure():
    # A 503 then a 200 exercises the shared _request_with_retry backoff path (single bulk
    # download: retry on the one request, no circuit breaker).
    resp_503 = Mock(status_code=503, headers={})
    resp_200 = Mock(status_code=200, headers={})
    resp_200.json.return_value = _catalog(_entry(cve_id="CVE-2024-9999"))

    with patch("src.extract.cve_api.requests.get", side_effect=[resp_503, resp_200]) as get, \
            patch("src.extract.cve_api.time.sleep") as sleep, \
            patch("src.extract.cve_api._throttle"):
        records = fetch_kev_catalog()

    assert [r["cve_id"] for r in records] == ["CVE-2024-9999"]
    assert get.call_count == 2     # retried once after the 503
    assert sleep.call_count == 1   # backed off before the retry
