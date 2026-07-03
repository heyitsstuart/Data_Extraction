"""Tests for the MITRE CWE catalog feed client (HTTP mocked, no network) — issue 003."""

from unittest.mock import Mock, patch

from src.extract import cwe_catalog
from src.extract.cwe_catalog import fetch_cwe_catalog


_HEADER = '"CWE-ID","Name","Weakness Abstraction","Status","Description"'


def _csv(*rows, header=_HEADER, bom=False):
    body = "\n".join([header, *rows]) + "\n"
    return (chr(0xFEFF) + body) if bom else body


def test_parses_and_normalizes_bare_numeric_ids():
    body = _csv(
        '"79","Cross-site Scripting","Base","Stable","Improper neutralization of input."',
        '"89","SQL Injection","Base","Stable","Improper neutralization of SQL."',
    )
    with patch.object(cwe_catalog, "_request_with_retry", return_value=body):
        records = fetch_cwe_catalog()
    assert records == [
        {"cwe_id": "CWE-79", "name": "Cross-site Scripting",
         "abstraction": "Base", "description": "Improper neutralization of input."},
        {"cwe_id": "CWE-89", "name": "SQL Injection",
         "abstraction": "Base", "description": "Improper neutralization of SQL."},
    ]


def test_already_prefixed_id_is_left_as_cwe_form():
    body = _csv('"CWE-352","CSRF","Compound","Stable","Cross-site request forgery."')
    with patch.object(cwe_catalog, "_request_with_retry", return_value=body):
        assert fetch_cwe_catalog()[0]["cwe_id"] == "CWE-352"


def test_strips_leading_bom_so_first_column_parses():
    body = _csv('"79","XSS","Base","Stable","desc"', bom=True)
    with patch.object(cwe_catalog, "_request_with_retry", return_value=body):
        records = fetch_cwe_catalog()
    assert records == [{"cwe_id": "CWE-79", "name": "XSS",
                        "abstraction": "Base", "description": "desc"}]


def test_rows_without_a_usable_id_are_skipped():
    body = _csv(
        '"79","XSS","Base","Stable","desc"',
        '"","No Id","Base","Stable","skip me"',   # blank id -> skipped
    )
    with patch.object(cwe_catalog, "_request_with_retry", return_value=body):
        records = fetch_cwe_catalog()
    assert [r["cwe_id"] for r in records] == ["CWE-79"]


def test_empty_and_header_only_feeds_yield_empty_list():
    for body in (_csv(), "", None):
        with patch.object(cwe_catalog, "_request_with_retry", return_value=body):
            assert fetch_cwe_catalog() == []


def test_passes_bytes_parser_to_retry_helper():
    # The client must ask the retry helper for raw bytes (parse=lambda r: r.content) —
    # MITRE zip-compresses the payload, and .text would decode zip bytes as mojibake.
    captured = {}

    def fake_retry(url, params, parse=None):
        captured["parse"] = parse
        return _csv('"79","XSS","Base","Stable","desc"')

    with patch.object(cwe_catalog, "_request_with_retry", side_effect=fake_retry):
        fetch_cwe_catalog()
    resp = Mock(content=b"RAW-BYTES")
    assert captured["parse"](resp) == b"RAW-BYTES"


def test_zip_compressed_payload_is_extracted():
    # MITRE serves https://cwe.mitre.org/data/csv/2000.csv as a ZIP archive containing
    # the CSV (found on the first production run) — the client must unzip it.
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("2000.csv", _csv('"79","XSS","Base","Stable","desc"'))

    with patch.object(cwe_catalog, "_request_with_retry", return_value=buf.getvalue()):
        records = fetch_cwe_catalog()
    assert records == [{"cwe_id": "CWE-79", "name": "XSS",
                        "abstraction": "Base", "description": "desc"}]


def test_plain_bytes_payload_is_decoded():
    # A mirror set via CWE_CATALOG_URL may serve the CSV uncompressed; bytes decode
    # UTF-8 (BOM-tolerant) and parse the same.
    body = _csv('"79","XSS","Base","Stable","desc"', bom=True).encode("utf-8")
    with patch.object(cwe_catalog, "_request_with_retry", return_value=body):
        assert fetch_cwe_catalog()[0]["cwe_id"] == "CWE-79"


def test_fetch_retries_on_transient_failure():
    # A 503 then a 200 exercises the shared _request_with_retry backoff path with a
    # bytes (CSV) payload — single bulk download, retry on the one request.
    resp_503 = Mock(status_code=503, headers={})
    resp_200 = Mock(status_code=200, headers={})
    resp_200.content = _csv('"79","XSS","Base","Stable","desc"').encode("utf-8")

    with patch("src.extract.cve_api.requests.get", side_effect=[resp_503, resp_200]) as get, \
            patch("src.extract.cve_api.time.sleep") as sleep, \
            patch("src.extract.cve_api._throttle"):
        records = fetch_cwe_catalog()

    assert [r["cwe_id"] for r in records] == ["CWE-79"]
    assert get.call_count == 2     # retried once after the 503
    assert sleep.call_count == 1   # backed off before the retry
