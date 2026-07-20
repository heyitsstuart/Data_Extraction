"""Tests for the aggregate & signal endpoints (issue 126) — HTTP seam only.

Behaviour is asserted *exclusively* through the in-process FastAPI test client over a
published snapshot fixture (the issue's testing decision); nothing touches app internals
or query text. Two fixtures:

* The main warehouse reuses the three-CVE star from the catalog tests, with KEV on
  0001 (overdue, ransomware) AND 0002 (due 2999 — the not-yet-due branch), EPSS on 0001
  only, and a CWE catalog naming CWE-79 but not CWE-89 (so a NULL cwe_name cohort exists).
* A separate recently-dated warehouse feeds the recent-activity tests — the 2024 fixtures
  are outside any trailing window, which itself is asserted (an empty feed, not an error).

Covered: one endpoint per aggregate mart returning it near-verbatim (severity trends,
weaknesses, remediation, vendors, methodology, exploitability), the KEV deadline / recent
activity / headline stats signal endpoints, the CWE-Top-25-style ranking over
``weakness_mart`` for a requested year, NULL cohorts surviving to JSON unchanged, the
ETag/cache contract, unknown-aggregate 404, and 503 before the first publish.
"""

from datetime import date, timedelta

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

# KEV on all three CVEs: 0001 and 0003 due in 2020 (overdue as of any rebuild), 0002 due
# 2999 (never overdue) — so the deadline endpoint serves both branches deterministically,
# and 0003 (overdue, NO patch ref) makes the remediation backlog measure nonzero. 0002 has
# no headline CVSS and no EPSS -> its deadline row carries NULL signals (the kept-NULL
# cohort).
_KEV = [
    {
        "cve_id": "CVE-2024-0001", "vendor_project": "Apache", "product": "Syncope",
        "vulnerability_name": "Apache Syncope RCE", "date_added": "2024-02-10",
        "short_description": "RCE.", "required_action": "Patch.",
        "due_date": "2020-01-01", "known_ransomware_use": True,
    },
    {
        "cve_id": "CVE-2024-0002", "vendor_project": "Vendor", "product": "Thing",
        "vulnerability_name": "Vendor Thing Bug", "date_added": "2024-02-11",
        "short_description": "Bug.", "required_action": "Mitigate.",
        "due_date": "2999-01-01", "known_ransomware_use": False,
    },
    {
        "cve_id": "CVE-2024-0003", "vendor_project": "Other", "product": "Widget",
        "vulnerability_name": "Other Widget Flaw", "date_added": "2024-03-05",
        "short_description": "Flaw.", "required_action": "Remove.",
        "due_date": "2020-06-01", "known_ransomware_use": False,
    },
]
_EPSS = [{"cve_id": "CVE-2024-0001", "epss_score": 0.97531,
          "epss_percentile": 0.99012, "score_date": "2024-03-15"}]

# CWE-79 is in the catalog, CWE-89 is not -> the weakness endpoints must serve a named
# row and a NULL-name row side by side (coverage gap visible, never dropped).
_CWE_CATALOG = [{"cwe_id": "CWE-79", "name": "Cross-site Scripting",
                 "abstraction": "Base", "description": "Improper neutralization."}]


def _publish(tmp_path, cves, cpes, cvss, cpe_dict, kev, epss, cwe_catalog):
    """Seed silver, build the warehouse, and publish one snapshot; return the serve root."""
    silver = tmp_path / "silver"
    write_silver(transform_legacy_records(cves, cpes, cvss), silver_root=str(silver))
    write_cpe_dictionary(cpe_dict, silver_root=str(silver))
    write_kev(kev, silver_root=str(silver))
    write_epss(epss, silver_root=str(silver))
    write_cwe_catalog(cwe_catalog, silver_root=str(silver))
    db = tmp_path / "warehouse.duckdb"
    run_from_silver(silver_dir=str(silver), db_path=str(db))
    root = str(tmp_path / "serve")
    publish_snapshot(warehouse_path=db.as_posix(), serve_root=root)
    return root


@pytest.fixture(scope="module")
def serve_root(tmp_path_factory):
    """One published snapshot of the enriched three-CVE warehouse (module-scoped: the
    snapshot is immutable, so every test reads the same bundle)."""
    return _publish(tmp_path_factory.mktemp("aggregates"),
                    _CVE, _CPE, _CVSS, _CPE_DICT, _KEV, _EPSS, _CWE_CATALOG)


@pytest.fixture
def client(serve_root):
    with TestClient(create_app(serve_root)) as c:
        yield c


def _iso(d):
    return d.isoformat() + "T00:00:00"


@pytest.fixture(scope="module")
def recent_client(tmp_path_factory):
    """A snapshot whose CVEs straddle the trailing window, for the recent-activity feed."""
    today = date.today()
    cves = [
        # Published 2 days ago, never modified -> in the window as 'new'.
        {"cve_id": "CVE-REC-NEW", "descriptions": "recent", "published": _iso(today - timedelta(days=2)),
         "vuln_status": "Analyzed", "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
        # Published far outside the window but modified 5 days ago -> in as 'modified'.
        {"cve_id": "CVE-REC-MOD", "descriptions": "touched", "published": _iso(today - timedelta(days=100)),
         "last_modified": _iso(today - timedelta(days=5)), "vuln_status": "Modified",
         "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
        # Both dates far outside the window -> excluded from the feed (but in the catalog).
        {"cve_id": "CVE-REC-OLD", "descriptions": "stale", "published": _iso(today - timedelta(days=400)),
         "last_modified": _iso(today - timedelta(days=300)), "vuln_status": "Analyzed",
         "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
    ]
    root = _publish(tmp_path_factory.mktemp("recent"), cves, [], [], [], [], [], [])
    with TestClient(create_app(root)) as c:
        yield c


def _items(client, path, **params):
    r = client.get(path, params=params or None)
    assert r.status_code == 200
    return r.json()["items"]


# --- aggregate marts served near-verbatim ----------------------------------------------

def test_severity_trends_serves_the_mart_including_null_severity_rows(client):
    items = _items(client, "/aggregates/severity-trends")
    # One row per (year, month, severity), NULL-severity cohorts intact and in mart order.
    assert [(i["year"], i["month"], i["base_severity"], i["cve_count"]) for i in items] == [
        (2024, 1, "CRITICAL", 1),
        (2024, 1, None, 1),
        (2024, 3, None, 1),
    ]
    # The unscored cohorts carry NULL avg scores — real JSON null, never a sentinel.
    assert items[0]["avg_base_score"] == 9.8
    assert items[1]["avg_base_score"] is None


def test_methodology_serves_version_by_scorer_rows(client):
    items = _items(client, "/aggregates/methodology")
    assert [(i["cvss_version"], i["source_type"], i["score_count"], i["cve_count"])
            for i in items] == [
        ("2.0", "Primary", 1, 1),
        ("3.1", "Primary", 1, 1),
        ("3.1", "Secondary", 2, 2),
    ]
    assert items[2]["avg_base_score"] == pytest.approx(7.65)


def test_exploitability_serves_cohorts_including_null_attack_vector(client):
    items = _items(client, "/aggregates/exploitability")
    rows = {(i["attack_vector"], i["is_analyzed"], i["has_exploit_ref"], i["has_patch_ref"]):
            i["cve_count"] for i in items}
    # 0001 is the analyzed NETWORK row; 0002/0003 share the no-Primary-CVSS cohort, whose
    # NULL attack_vector survives to the JSON unchanged.
    assert rows == {("NETWORK", True, True, True): 1, (None, False, False, False): 2}


def test_vendors_serves_rankable_vendor_product_rows(client):
    items = _items(client, "/aggregates/vendors")
    assert [(i["vendor"], i["product"], i["cve_count"]) for i in items] == [
        ("apache", "syncope", 2), ("linux", "ubuntu", 1)]
    apache = items[0]
    assert apache["cpe_title"] == "Apache Syncope"
    assert apache["avg_base_score"] == 9.8   # 0002's NULL score drops out of avg
    assert items[1]["is_deprecated"] is True


def test_weaknesses_serves_the_mart_with_null_name_cohort(client):
    items = _items(client, "/aggregates/weaknesses")
    assert [(i["cwe_id"], i["year"], i["cve_count"]) for i in items] == [
        ("CWE-79", 2024, 2), ("CWE-89", 2024, 1)]
    named, unnamed = items
    assert named["cwe_name"] == "Cross-site Scripting"
    assert named["kev_share"] == 1.0            # both CWE-79 CVEs are KEV
    assert named["avg_epss_score"] == pytest.approx(0.9753)
    assert named["exploit_ref_share"] == 0.5
    # CWE-89 is absent from the MITRE catalog: served with a NULL name, never dropped.
    assert unnamed["cwe_name"] is None


def test_remediation_serves_backlog_cohorts_with_overdue_measure(client):
    items = _items(client, "/aggregates/remediation")
    rows = {(i["year"], i["month"], i["base_severity"], i["has_patch_ref"]): i for i in items}
    assert set(rows) == {(2024, 1, None, False), (2024, 1, "CRITICAL", True),
                         (2024, 3, None, False)}
    # 0003 is KEV, past due, and has no patch ref -> the overdue-no-patch backlog measure
    # lands in its (unscored, no-patch) cohort. 0001 is past due but HAS a patch, and
    # 0002 is not yet due — neither contributes.
    assert rows[(2024, 3, None, False)]["kev_overdue_no_patch"] == 1
    assert rows[(2024, 1, None, False)]["kev_overdue_no_patch"] == 0
    assert rows[(2024, 1, "CRITICAL", True)]["kev_overdue_no_patch"] == 0


def test_unknown_aggregate_is_404(client):
    assert client.get("/aggregates/no-such-mart").status_code == 404


# --- vendors: the one bounded aggregate (issue 151) ------------------------------------
# vendor_risk_mart is per (vendor, product) — 120k+ rows in production, not a small
# grouped rollup — so unlike its siblings this endpoint is a server-side top-N: the
# Analytics page fetches ~20 rows to draw 20 bars, never the whole mart.

def test_vendors_response_is_bounded_by_limit(client):
    # The bounded-response assertion: ?limit=N returns AT MOST N rows even though the
    # mart holds more, cut top-first in the mart's ranking order.
    items = _items(client, "/aggregates/vendors?limit=1")
    assert [(i["vendor"], i["product"], i["cve_count"]) for i in items] == [
        ("apache", "syncope", 2)]


def test_vendors_default_is_top_20(client):
    # No query string → the default top-20 cut (the Analytics chart's page size). The
    # fixture mart has 2 rows, so the default bound must serve both — a short mart is
    # served whole, never padded or errored.
    items = _items(client, "/aggregates/vendors")
    assert [(i["vendor"], i["product"]) for i in items] == [
        ("apache", "syncope"), ("linux", "ubuntu")]
    # The 2-row fixture cannot distinguish a default of 20 from any larger default, so
    # pin the declared contract where FastAPI states it: the OpenAPI schema.
    params = {p["name"]: p for p in client.get("/openapi.json").json()
              ["paths"]["/aggregates/vendors"]["get"]["parameters"]}
    assert params["limit"]["schema"]["default"] == 20
    assert params["limit"]["schema"]["maximum"] == 200


def test_vendors_limit_is_validated(client):
    assert client.get("/aggregates/vendors?limit=0").status_code == 422
    assert client.get("/aggregates/vendors?limit=201").status_code == 422


# --- CWE Top 25: an endpoint over weakness_mart, never a new table ---------------------

def test_cwe_top25_ranks_the_requested_year(client):
    body = client.get("/aggregates/cwe-top-25", params={"year": 2024}).json()
    assert body["year"] == 2024
    assert [(i["rank"], i["cwe_id"], i["cve_count"]) for i in body["items"]] == [
        (1, "CWE-79", 2), (2, "CWE-89", 1)]
    # Rows are weakness_mart rows: the enrichment measures ride along with the rank.
    assert body["items"][0]["cwe_name"] == "Cross-site Scripting"
    assert body["items"][0]["kev_share"] == 1.0


def test_cwe_top25_defaults_to_the_latest_year_in_the_mart(client):
    body = client.get("/aggregates/cwe-top-25").json()
    assert body["year"] == 2024
    assert [i["cwe_id"] for i in body["items"]] == ["CWE-79", "CWE-89"]


def test_cwe_top25_year_with_no_rows_is_empty_not_an_error(client):
    body = client.get("/aggregates/cwe-top-25", params={"year": 1999}).json()
    assert body == {"year": 1999, "items": []}


def test_cwe_top25_limit_truncates_the_ranking(client):
    body = client.get("/aggregates/cwe-top-25", params={"limit": 1}).json()
    assert [(i["rank"], i["cwe_id"]) for i in body["items"]] == [(1, "CWE-79")]


# --- KEV deadlines ----------------------------------------------------------------------

def test_kev_deadlines_serves_the_worklist_in_due_date_order(client):
    items = _items(client, "/kev/deadlines")
    # Ordered by due date: the two 2020 deadlines first, the 2999 one last.
    assert [i["cve_id"] for i in items] == [
        "CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0002"]
    overdue, upcoming = items[0], items[2]
    assert overdue["is_overdue"] is True and overdue["days_until_due"] < 0
    assert upcoming["is_overdue"] is False and upcoming["days_until_due"] > 0
    assert overdue["known_ransomware_use"] is True
    assert overdue["vulnerability_name"] == "Apache Syncope RCE"
    assert overdue["kev_due_date"] == "2020-01-01"   # dates serialize as ISO strings


def test_kev_deadlines_null_signal_cohort_survives(client):
    # 0002 has no headline CVSS and no EPSS: its worklist row keeps real JSON nulls.
    row = next(i for i in _items(client, "/kev/deadlines") if i["cve_id"] == "CVE-2024-0002")
    assert row["base_severity"] is None
    assert row["base_score"] is None
    assert row["epss_score"] is None


# --- recent activity --------------------------------------------------------------------

def test_recent_activity_serves_the_window_most_recent_first(recent_client):
    items = _items(recent_client, "/activity/recent")
    assert [(i["cve_id"], i["activity_kind"]) for i in items] == [
        ("CVE-REC-NEW", "new"), ("CVE-REC-MOD", "modified")]
    # Unenriched feed rows keep NULL signals (coverage gap visible, not dropped).
    assert items[0]["base_severity"] is None
    assert items[0]["is_kev"] is False
    assert items[0]["epss_score"] is None


def test_recent_activity_outside_window_is_an_empty_feed(client):
    # The 2024-dated warehouse has nothing in any current trailing window: an empty feed,
    # not an error and not stale rows.
    assert _items(client, "/activity/recent") == []


# --- headline stats ---------------------------------------------------------------------

def test_headline_stats_serves_the_single_kpi_row_as_an_object(client):
    r = client.get("/stats/headline")
    assert r.status_code == 200
    stats = r.json()
    assert stats["total_cves"] == 3
    assert stats["critical_count"] == 1
    assert stats["unscored_count"] == 2          # the NULL-severity bucket, explicit
    assert stats["kev_count"] == 3
    assert stats["kev_overdue_count"] == 2       # 0001 and 0003 are past due; 0002 is not
    assert stats["patch_reference_share"] == pytest.approx(0.3333)
    assert stats["scored_coverage_share"] == pytest.approx(0.3333)
    assert stats["max_published_date"] == "2024-03-01"
    assert stats["epss_score_date"] == "2024-03-15"


# --- ETag / cache contract --------------------------------------------------------------

def test_responses_carry_the_snapshot_etag_and_revalidate_to_304(client):
    snapshot_id = client.get("/health").json()["snapshot_id"]
    r = client.get("/aggregates/severity-trends")
    assert r.headers["ETag"] == f'"{snapshot_id}"'
    assert r.headers["Cache-Control"] == "public, no-cache"
    # A conditional GET with the current ETag revalidates cheaply on every new endpoint.
    for path in ("/aggregates/weaknesses", "/aggregates/cwe-top-25",
                 "/aggregates/vendors", "/kev/deadlines", "/activity/recent",
                 "/stats/headline"):
        assert client.get(path, headers={"If-None-Match": f'"{snapshot_id}"'}
                          ).status_code == 304


# --- no snapshot ------------------------------------------------------------------------

def test_endpoints_503_until_a_snapshot_is_published(tmp_path):
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        for path in ("/aggregates/severity-trends", "/aggregates/cwe-top-25",
                     "/aggregates/vendors", "/kev/deadlines", "/activity/recent",
                     "/stats/headline"):
            assert c.get(path).status_code == 503, path
