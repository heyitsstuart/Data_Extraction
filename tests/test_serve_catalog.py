"""Tests for the CVE list & detail endpoints (issue 124) — HTTP seam only.

Behaviour is asserted *exclusively* through the in-process FastAPI test client over a
published snapshot fixture; nothing touches app internals or query text. The fixture builds
a tiny warehouse (three CVEs spanning the edge cases that matter), publishes it into a temp
serve root, and drives the API over HTTP:

* ``CVE-2024-0001`` — CRITICAL 9.8, KEV (ransomware, overdue), EPSS 0.975, CWE-79 + CWE-89,
  vendors apache + linux, patch + exploit references. The fully-enriched row.
* ``CVE-2024-0002`` — no headline CVSS (Secondary-only → NULL severity), no KEV, no EPSS,
  CWE-79, vendor apache. The partially-enriched row.
* ``CVE-2024-0003`` — Rejected, no CPE, no CVSS, empty CWE. The bare row: NULL signals and
  EMPTY (not NULL, not dropped) list columns — the coverage-gap case that must stay visible.

Covered: every list filter (severity, is_kev, EPSS threshold, vendor, CWE, year, patch),
keyset pagination on cve_id (stable, no repeats/skips, no OFFSET), detail lookup + 404,
NULL→null / LIST→array / empty-list serialization, and unscored rows present in lists.
"""

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from src.load.run_load import run_from_silver
from src.publish.snapshot import publish_snapshot
from src.serve.app import create_app
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.cwe_catalog import write_cwe_catalog
from src.silver.epss import write_epss
from src.silver.kev import write_kev
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver

from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT

# KEV + EPSS on 0001 only, so exactly one row carries KEV/EPSS signals and the other two
# keep NULL signals (the coverage-gap cohort the list must still surface).
_KEV = [{
    "cve_id": "CVE-2024-0001", "vendor_project": "Apache", "product": "Syncope",
    "vulnerability_name": "Apache Syncope RCE", "date_added": "2024-02-10",
    "short_description": "RCE.", "required_action": "Patch.",
    "due_date": "2020-01-01", "known_ransomware_use": True,
}]
_EPSS = [{"cve_id": "CVE-2024-0001", "epss_score": 0.97531,
          "epss_percentile": 0.99012, "score_date": "2024-03-15"}]

_UTC = timezone.utc


@pytest.fixture
def serve_root(tmp_path):
    """A serve root holding a single published snapshot of the three-CVE warehouse."""
    silver = tmp_path / "silver"
    write_silver(transform_legacy_records(_CVE, _CPE, _CVSS), silver_root=str(silver))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(silver))
    write_kev(_KEV, silver_root=str(silver))
    write_epss(_EPSS, silver_root=str(silver))
    write_cwe_catalog([], silver_root=str(silver))
    db = tmp_path / "warehouse.duckdb"
    run_from_silver(silver_dir=str(silver), db_path=str(db))
    root = str(tmp_path / "serve")
    publish_snapshot(warehouse_path=db.as_posix(), serve_root=root)
    return root


@pytest.fixture
def client(serve_root):
    with TestClient(create_app(serve_root)) as c:
        yield c


def _ids(body):
    return [item["cve_id"] for item in body["items"]]


# --- list: unfiltered surface, including the coverage-gap cohort -----------------------

def test_list_returns_every_cve_including_unscored(client):
    r = client.get("/cves")
    assert r.status_code == 200
    # All three appear — the Secondary-only (0002) and the Rejected/no-CVSS (0003) rows are
    # NOT truncated just because they have no headline severity.
    assert set(_ids(r.json())) == {"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}


def test_unscored_rows_carry_null_signals(client):
    row = next(i for i in client.get("/cves").json()["items"]
               if i["cve_id"] == "CVE-2024-0003")
    assert row["base_severity"] is None
    assert row["base_score"] is None
    assert row["epss_score"] is None
    assert row["is_kev"] is False


# --- list: filters --------------------------------------------------------------------

def test_filter_by_severity(client):
    assert _ids(client.get("/cves", params={"severity": "CRITICAL"}).json()) == \
        ["CVE-2024-0001"]


def test_severity_filter_finds_cna_rated_cves_by_default(client):
    # Issue 158 follow-up: 0002 is MEDIUM per its vendor and unrated by NVD. "Show me the
    # mediums" means the CVE, not NVD's queue — on the real catalog the NVD-only reading
    # hid 85 CRITICAL CVEs that are in CISA KEV.
    assert _ids(client.get("/cves", params={"severity": "MEDIUM"}).json()) == \
        ["CVE-2024-0002"]
    # Every row still says which source rated it, so recall never costs attribution.
    row = client.get("/cves", params={"severity": "MEDIUM"}).json()["items"][0]
    assert row["score_provenance"] == "SECONDARY_ONLY"
    assert row["base_severity"] is None and row["secondary_base_severity"] == "MEDIUM"


def test_score_source_nvd_restores_the_strict_cohort(client):
    # The provenance-sensitive question ("what has NIST actually assessed?"), and the way to
    # reconcile a query against the aggregate marts, which stay NVD-only by design.
    assert _ids(client.get(
        "/cves", params={"severity": "MEDIUM", "score_source": "nvd"}).json()) == []
    assert _ids(client.get(
        "/cves", params={"severity": "CRITICAL", "score_source": "nvd"}).json()) == \
        ["CVE-2024-0001"]
    # ...and it is explicitly the same as the default for an NVD-rated CVE.
    assert _ids(client.get("/cves", params={"severity": "CRITICAL"}).json()) == \
        ["CVE-2024-0001"]


def test_score_source_rejects_an_unknown_value(client):
    # The column is looked up in a fixed map, never interpolated from the caller's string;
    # the pattern makes that a 422 rather than a KeyError.
    assert client.get(
        "/cves", params={"severity": "HIGH", "score_source": "base_severity; DROP"}
    ).status_code == 422


def test_a_cve_nobody_scored_answers_no_severity_filter(client):
    # Widening to "any" must not sweep in the genuinely unscored: 0003 has no CVSS from any
    # source, and "unscored" is still not a quiet fifth severity.
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        assert "CVE-2024-0003" not in _ids(
            client.get("/cves", params={"severity": severity}).json())


def test_filter_by_is_kev(client):
    assert _ids(client.get("/cves", params={"is_kev": "true"}).json()) == ["CVE-2024-0001"]
    # is_kev=false keeps the two non-KEV rows (including the unscored ones).
    assert set(_ids(client.get("/cves", params={"is_kev": "false"}).json())) == \
        {"CVE-2024-0002", "CVE-2024-0003"}


def test_filter_by_epss_threshold(client):
    assert _ids(client.get("/cves", params={"epss_min": 0.9}).json()) == ["CVE-2024-0001"]
    # A threshold above the only score excludes it (and NULL EPSS never passes a threshold).
    assert _ids(client.get("/cves", params={"epss_min": 0.99}).json()) == []


def test_filter_by_vendor(client):
    # apache is affected in both 0001 (syncope) and 0002 (shared product).
    assert set(_ids(client.get("/cves", params={"vendor": "apache"}).json())) == \
        {"CVE-2024-0001", "CVE-2024-0002"}
    assert _ids(client.get("/cves", params={"vendor": "linux"}).json()) == ["CVE-2024-0001"]


def test_filter_by_cwe(client):
    assert _ids(client.get("/cves", params={"cwe": "CWE-89"}).json()) == ["CVE-2024-0001"]
    assert set(_ids(client.get("/cves", params={"cwe": "CWE-79"}).json())) == \
        {"CVE-2024-0001", "CVE-2024-0002"}


def test_filter_by_year(client):
    assert set(_ids(client.get("/cves", params={"year": 2024}).json())) == \
        {"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}
    assert _ids(client.get("/cves", params={"year": 2023}).json()) == []


def test_filter_by_patch_availability(client):
    assert _ids(client.get("/cves", params={"has_patch": "true"}).json()) == \
        ["CVE-2024-0001"]


def test_filters_combine_conjunctively(client):
    # CRITICAL AND kev AND apache -> only 0001; CRITICAL AND vendor=linux still 0001;
    # HIGH AND kev -> none (0001 is CRITICAL).
    assert _ids(client.get(
        "/cves", params={"severity": "CRITICAL", "is_kev": "true", "vendor": "apache"}
    ).json()) == ["CVE-2024-0001"]
    assert _ids(client.get(
        "/cves", params={"severity": "HIGH", "is_kev": "true"}).json()) == []


# --- list: keyset pagination ----------------------------------------------------------

def test_keyset_pagination_is_stable_and_gapless(client):
    full = _ids(client.get("/cves", params={"limit": 100}).json())
    assert full == ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]  # ordered by cve_id

    page1 = client.get("/cves", params={"limit": 2}).json()
    assert _ids(page1) == ["CVE-2024-0001", "CVE-2024-0002"]
    assert page1["next_cursor"] == "CVE-2024-0002"

    page2 = client.get("/cves", params={"limit": 2, "cursor": page1["next_cursor"]}).json()
    assert _ids(page2) == ["CVE-2024-0003"]
    # Last page: fewer rows than the limit -> no further cursor.
    assert page2["next_cursor"] is None

    # Walking the pages reproduces the full ordered set exactly: no repeats, no skips.
    assert _ids(page1) + _ids(page2) == full


def test_cursor_is_exclusive(client):
    # Resuming after the first id skips it and returns only what follows.
    body = client.get("/cves", params={"cursor": "CVE-2024-0001"}).json()
    assert _ids(body) == ["CVE-2024-0002", "CVE-2024-0003"]


# --- detail ---------------------------------------------------------------------------

def test_detail_returns_one_catalog_row(client):
    r = client.get("/cves/CVE-2024-0001")
    assert r.status_code == 200
    row = r.json()
    assert row["cve_id"] == "CVE-2024-0001"
    assert row["base_severity"] == "CRITICAL"
    assert row["base_score"] == 9.8
    assert row["is_kev"] is True
    assert row["known_ransomware_use"] is True
    assert row["kev_vulnerability_name"] == "Apache Syncope RCE"
    assert row["epss_score"] == pytest.approx(0.97531)


def test_detail_unknown_id_is_404(client):
    r = client.get("/cves/CVE-1999-9999")
    assert r.status_code == 404


# --- serialization contracts ----------------------------------------------------------

def test_list_columns_serialize_as_json_arrays(client):
    row = client.get("/cves/CVE-2024-0001").json()
    # DuckDB LIST -> JSON array, sorted/ordered as the mart defines.
    assert row["cwe_ids"] == ["CWE-79", "CWE-89"]
    assert row["top_vendors"] == ["apache", "linux"]


def test_empty_list_columns_stay_empty_arrays_not_null(client):
    # 0003 has no CWE and no CPE: empty arrays, never null, never a dropped row.
    row = client.get("/cves/CVE-2024-0003").json()
    assert row["cwe_ids"] == []
    assert row["top_vendors"] == []


def test_published_date_is_served_as_an_iso_string_beside_the_key(client):
    # issue 147: consumers read a ready-made ISO date instead of slicing the YYYYMMDD key.
    # The key stays too, so nothing that already reads it breaks.
    row = client.get("/cves/CVE-2024-0001").json()
    assert row["published_date"] == "2024-01-01"
    assert row["published_date_key"] == 20240101


def test_published_date_is_served_on_every_list_row(client):
    # The list shares the mart's shape, so the date rides on every row, not just detail.
    listed = {row["cve_id"]: row["published_date"] for row in client.get("/cves").json()["items"]}
    assert listed == {"CVE-2024-0001": "2024-01-01", "CVE-2024-0002": "2024-01-05",
                      "CVE-2024-0003": "2024-03-01"}


def test_null_signals_serialize_as_json_null(client):
    row = client.get("/cves/CVE-2024-0003").json()
    for field in ("base_score", "base_severity", "epss_score", "kev_date_added",
                  "kev_due_date", "primary_cwe_id"):
        assert row[field] is None


# --- no snapshot ----------------------------------------------------------------------

def test_endpoints_503_until_a_snapshot_is_published(tmp_path):
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        assert c.get("/cves").status_code == 503
        assert c.get("/cves/CVE-2024-0001").status_code == 503
