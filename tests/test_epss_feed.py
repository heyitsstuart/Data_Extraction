"""Tests for the FIRST.org EPSS feed client (HTTP mocked, no network) — issue 002."""

import gzip
from unittest.mock import Mock, patch

from src.extract import epss_feed
from src.extract.epss_feed import fetch_epss_scores


def _gzip_csv(*data_rows, score_date="2023-03-15T00:00:00+0000", header=True):
    """Build a gzipped EPSS CSV payload (comment header + column header + data rows)."""
    lines = [f"#model_version:v2023.03.01,score_date:{score_date}"]
    if header:
        lines.append("cve,epss,percentile")
    lines.extend(data_rows)
    return gzip.compress(("\n".join(lines) + "\n").encode("utf-8"))


def test_parses_gzipped_csv_with_header_and_score_date():
    body = _gzip_csv("CVE-2021-1234,0.000950,0.250000",
                     "CVE-2022-5678,0.870000,0.990000")
    with patch.object(epss_feed, "_request_with_retry", return_value=body):
        records = fetch_epss_scores()
    assert records == [
        {"cve_id": "CVE-2021-1234", "epss_score": 0.00095,
         "epss_percentile": 0.25, "score_date": "2023-03-15"},
        {"cve_id": "CVE-2022-5678", "epss_score": 0.87,
         "epss_percentile": 0.99, "score_date": "2023-03-15"},
    ]


def test_score_date_is_truncated_to_a_date():
    body = _gzip_csv("CVE-2021-1234,0.1,0.2", score_date="2024-11-02T12:34:56+0000")
    with patch.object(epss_feed, "_request_with_retry", return_value=body):
        assert fetch_epss_scores()[0]["score_date"] == "2024-11-02"


def test_empty_and_header_only_feeds_yield_empty_list():
    for body in (_gzip_csv(), gzip.compress(b"")):
        with patch.object(epss_feed, "_request_with_retry", return_value=body):
            assert fetch_epss_scores() == []


def test_malformed_rows_are_skipped():
    body = _gzip_csv("CVE-2021-1234,0.5,0.6",
                     "CVE-2022-0000,not-a-number,0.1",   # bad score -> skipped
                     "CVE-2023-0000,0.2")                # too few columns -> skipped
    with patch.object(epss_feed, "_request_with_retry", return_value=body):
        records = fetch_epss_scores()
    assert [r["cve_id"] for r in records] == ["CVE-2021-1234"]


def test_passes_raw_bytes_parser_to_retry_helper():
    # The client must ask the retry helper for raw bytes (parse=lambda r: r.content), not
    # JSON — the feed is gzipped CSV. Assert the parser pulls .content off the response.
    captured = {}

    def fake_retry(url, params, parse=None):
        captured["parse"] = parse
        return _gzip_csv("CVE-2021-1234,0.5,0.6")

    with patch.object(epss_feed, "_request_with_retry", side_effect=fake_retry):
        fetch_epss_scores()
    resp = Mock(content=b"RAW")
    assert captured["parse"](resp) == b"RAW"


def test_fetch_retries_on_transient_failure():
    # A 503 then a 200 exercises the shared _request_with_retry backoff path with a raw
    # bytes (gzip) payload — single bulk download, retry on the one request.
    resp_503 = Mock(status_code=503, headers={})
    resp_200 = Mock(status_code=200, headers={})
    resp_200.content = _gzip_csv("CVE-2024-9999,0.42,0.84")

    with patch("src.extract.cve_api.requests.get", side_effect=[resp_503, resp_200]) as get, \
            patch("src.extract.cve_api.time.sleep") as sleep, \
            patch("src.extract.cve_api._throttle"):
        records = fetch_epss_scores()

    assert [r["cve_id"] for r in records] == ["CVE-2024-9999"]
    assert get.call_count == 2     # retried once after the 503
    assert sleep.call_count == 1   # backed off before the retry
