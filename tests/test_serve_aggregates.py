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

from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT, _cvss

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


# The miniature of the real feed problem, sized so the two halves of the anomaly rule can
# be told apart (issue 144). Against a catalog of 240 and a median of one modification a
# day, the re-stamp day (60 CVEs, 25% of the catalog) trips both the relative and the
# absolute test, while the busy day (11 CVEs, 4.6%) trips only the relative one — the
# proportions of a real snapshot, where organic days peak near 0.3% of the catalog and a
# reindex re-stamps ~96% of it.
_ANOMALY_ROWS = 60
_BUSY_ROWS = 11
_CATALOG_SIZE = 240


def _rec(cve_id, published_days_ago, modified_days_ago=None, description="x"):
    today = date.today()
    record = {"cve_id": cve_id, "descriptions": description,
              "published": _iso(today - timedelta(days=published_days_ago)),
              "vuln_status": "Analyzed", "source_identifier": "nvd@nist.gov",
              "references": [], "cwe": []}
    if modified_days_ago is not None:
        record["last_modified"] = _iso(today - timedelta(days=modified_days_ago))
        record["vuln_status"] = "Modified"
    return record


def _rec_kev(cve_id):
    return {"cve_id": cve_id, "vendor_project": "V", "product": "P",
            "vulnerability_name": f"{cve_id} flaw", "date_added": "2024-01-01",
            "short_description": "d.", "required_action": "Patch.",
            "due_date": "2030-01-01", "known_ransomware_use": False}


@pytest.fixture(scope="module")
def recent_client(tmp_path_factory):
    """A snapshot shaped like the real feed problem (issue 144).

    Straddles the trailing window, mixes dangerous and dull modifications, and re-stamps a
    dozen CVEs on one day — the miniature of the mass-modify that made the raw mart useless.
    """
    cves = [
        _rec("CVE-REC-NEW", 2, description="recent"),
        _rec("CVE-REC-NEWKEV", 1, description="recent and exploited"),
        # Published long ago, modified inside the window, and dangerous: the "old but
        # crucial" catch the second strand exists for.
        _rec("CVE-REC-MOD", 100, 5, description="touched and exploited"),
        _rec("CVE-REC-CRIT", 100, 6, description="touched and critical"),
        # Modified inside the window but carrying no danger signal at all -> not a strand.
        _rec("CVE-REC-DULL", 100, 7, description="touched, uninteresting"),
        # Both dates outside the window -> in the catalog, absent from the feed.
        _rec("CVE-REC-OLD", 400, 300, description="stale"),
    ]
    # The re-stamp day: a quarter of the catalog modified at once. Every row on it would
    # qualify as dangerous-and-active — suppression is the only thing keeping them out.
    cves += [_rec(f"CVE-REC-R{n:02d}", 200, 3, description="re-stamped")
             for n in range(_ANOMALY_ROWS)]
    # The busy day: well above the window's median, but nowhere near a catalog-wide event.
    # These are real work and must survive.
    cves += [_rec(f"CVE-REC-B{n:02d}", 200, 4, description="a busy day")
             for n in range(_BUSY_ROWS)]
    # Filler outside the window, so the catalog is much larger than any one day's activity
    # — the proportion the absolute half of the rule is measured against.
    cves += [_rec(f"CVE-REC-F{n:03d}", 400, description="old")
             for n in range(_CATALOG_SIZE - len(cves))]
    kev = [_rec_kev(c) for c in ["CVE-REC-NEWKEV", "CVE-REC-MOD"]
           + [f"CVE-REC-R{n:02d}" for n in range(_ANOMALY_ROWS)]
           + [f"CVE-REC-B{n:02d}" for n in range(_BUSY_ROWS)]]
    cvss = [_cvss("CVE-REC-CRIT", "3.1", "Primary", "nvd@nist.gov", "CVSS:3.1/x", 9.1,
                  "CRITICAL")]
    root = _publish(tmp_path_factory.mktemp("recent"), cves, [], cvss, [], kev, [], [])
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

def test_kev_deadlines_ranks_ransomware_first_not_the_deadline(client):
    # Issue 146: the deadline is context, not the ranking — 99.6% of the real worklist is
    # past due, so due-date order is three years of ties in id order. 0001 leads on
    # ransomware use (the binary "weaponized now" signal) despite 0003 being the newer
    # deadline; the two rows with nothing to rank on fall back to the id.
    items = _items(client, "/kev/deadlines")
    assert [i["cve_id"] for i in items] == [
        "CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"]
    lead = items[0]
    assert lead["known_ransomware_use"] is True
    assert lead["epss_band"] == 3                  # 0.97531 -> the top band
    # The deadline maths still rides along per row, for both branches.
    assert lead["is_overdue"] is True and lead["days_until_due"] < 0
    upcoming = next(i for i in items if i["cve_id"] == "CVE-2024-0002")
    assert upcoming["is_overdue"] is False and upcoming["days_until_due"] > 0
    assert lead["vulnerability_name"] == "Apache Syncope RCE"
    assert lead["kev_due_date"] == "2020-01-01"    # dates serialize as ISO strings


def test_kev_deadlines_limit_serves_the_top_of_the_ranking(client):
    # What the Console tab's KEV teaser fetches (issue 153): the five most dangerous, not
    # the whole worklist and not the five soonest due.
    assert [i["cve_id"] for i in _items(client, "/kev/deadlines?limit=1")] == [
        "CVE-2024-0001"]
    # Omitted, the whole worklist is served — the KEV tab wants all of it.
    assert len(_items(client, "/kev/deadlines")) == 3
    assert client.get("/kev/deadlines?limit=0").status_code == 422
    assert client.get("/kev/deadlines?limit=201").status_code == 422


def test_kev_deadlines_null_signal_cohort_survives(client):
    # 0002 has no headline CVSS and no EPSS: its worklist row keeps real JSON nulls.
    row = next(i for i in _items(client, "/kev/deadlines") if i["cve_id"] == "CVE-2024-0002")
    assert row["base_severity"] is None
    assert row["base_score"] is None
    assert row["epss_score"] is None
    # And no EPSS means no band: unscored is not "the lowest band" (issue 146).
    assert row["epss_band"] is None


# --- recent activity: the two danger-ranked strands (issue 144) -------------------------
# The one endpoint that aggregates at request time. NVD's mass-modifies (~337k CVEs
# re-stamped in a day) make the raw mart unreadable as a feed, so the noise treatment is a
# serve-layer reading of the data and the pipeline stays untouched.

def _feed(client, **params):
    r = client.get("/activity/recent", params=params or None)
    assert r.status_code == 200
    return r.json()


def test_recent_activity_splits_new_from_still_active(recent_client):
    feed = _feed(recent_client)
    # Strand one is what actually landed in the window, ranked by danger: the KEV CVE
    # leads even though the other was published on the same side of the window.
    assert [i["cve_id"] for i in feed["new"]] == ["CVE-REC-NEWKEV", "CVE-REC-NEW"]
    assert {i["activity_kind"] for i in feed["new"]} == {"new"}
    # Strand two is "old but crucial": modified in the window AND dangerous. CVE-REC-DULL
    # was modified just as recently and is not in it — a modification is not a signal.
    active = [i["cve_id"] for i in feed["active"]]
    assert "CVE-REC-MOD" in active and "CVE-REC-CRIT" in active
    assert "CVE-REC-DULL" not in active
    assert "CVE-REC-OLD" not in active, "outside the window entirely"


def test_recent_activity_qualifies_the_active_strand_by_danger_not_by_recency(recent_client):
    active = {i["cve_id"]: i for i in _feed(recent_client)["active"]}
    # Two different ways of being dangerous, both admitted: known-exploited, and a
    # CRITICAL headline score. (EPSS >= the HIGH band is the third.)
    assert active["CVE-REC-MOD"]["is_kev"] is True
    assert active["CVE-REC-CRIT"]["base_severity"] == "CRITICAL"
    assert "CVE-REC-DULL" not in active


def test_recent_activity_collapses_a_mass_modify_day_and_says_so(recent_client):
    # The whole point: 60 KEV CVEs re-stamped on one day are every bit as "dangerous and
    # recently active" as CVE-REC-MOD, and a feed that lists them is reindex noise wearing
    # a danger badge. They are dropped, and the day is reported so a page can state what it
    # is not showing rather than silently swallowing it.
    feed = _feed(recent_client, limit=200)
    assert [i["day"] for i in feed["anomaly_days"]] == [
        (date.today() - timedelta(days=3)).isoformat()]
    assert feed["anomaly_days"][0]["modified_count"] == _ANOMALY_ROWS
    restamped = [i["cve_id"] for i in feed["new"] + feed["active"]
                 if i["cve_id"].startswith("CVE-REC-R")]
    assert restamped == []


def test_recent_activity_keeps_a_merely_busy_day(recent_client):
    # The other half of the rule, and the one real data forced: on the 2026-07-21 snapshot
    # the relative test alone flagged six ordinary days (402–1,195 modifications against a
    # median of 36) and would have dropped a third of the window's activity as noise. A day
    # is a re-stamp only if it ALSO covers a share of the catalog no curation process
    # reaches — 11 of 240 here is far above the median and nowhere near that, so the rows
    # on it are real work and stay.
    feed = _feed(recent_client, limit=200)
    assert (date.today() - timedelta(days=4)).isoformat() not in [
        i["day"] for i in feed["anomaly_days"]]
    busy = [i["cve_id"] for i in feed["active"] if i["cve_id"].startswith("CVE-REC-B")]
    assert len(busy) == _BUSY_ROWS


def test_recent_activity_dates_a_row_by_its_own_activity(recent_client):
    # A row's activity day is the date of the thing that happened to it — publication for a
    # newly-landed CVE, the modification for a re-touched one — never the later of the two.
    # Dating a new CVE by a later re-stamp would sort it by, and suppress it with, an event
    # that has nothing to do with its landing.
    feed = _feed(recent_client, limit=200)
    new = {i["cve_id"]: i for i in feed["new"]}
    assert new["CVE-REC-NEW"]["activity_day"] == new["CVE-REC-NEW"]["published_date"]
    active = {i["cve_id"]: i for i in feed["active"]}
    assert active["CVE-REC-MOD"]["activity_day"] == active["CVE-REC-MOD"]["last_modified_date"]
    assert active["CVE-REC-MOD"]["published_date"] < active["CVE-REC-MOD"]["activity_day"]


def test_recent_activity_rows_carry_what_a_triage_row_shows(recent_client):
    # The feed's rows and the /search rows the same list component renders must be the same
    # shape, so the mart's columns are served with the catalog's folded in beside them.
    row = next(i for i in _feed(recent_client)["active"] if i["cve_id"] == "CVE-REC-CRIT")
    assert row["description"] == "touched and critical"
    assert row["base_score"] == 9.1
    assert row["known_ransomware_use"] is False
    assert row["published_date"] and row["last_modified_date"]
    # The console's severity chips filter on the effective severity (issue 158). Without
    # these two the chips would silently fall back to NVD-only on THIS feed while /cves and
    # the KEV worklist honoured the wider reading — caught by driving the real console.
    assert row["effective_base_severity"] == "CRITICAL"
    assert row["score_provenance"] == "NVD"


def test_recent_activity_strands_are_bounded_per_strand(recent_client):
    feed = _feed(recent_client, limit=1)
    assert [i["cve_id"] for i in feed["new"]] == ["CVE-REC-NEWKEV"]
    assert len(feed["active"]) == 1
    assert recent_client.get("/activity/recent?limit=0").status_code == 422
    assert recent_client.get("/activity/recent?limit=201").status_code == 422


def test_recent_activity_outside_window_is_an_empty_feed(client):
    # The 2024-dated warehouse has nothing in any current trailing window: empty strands,
    # not an error and not stale rows — and no day can be anomalous in an empty window.
    feed = _feed(client)
    assert {k: v for k, v in feed.items() if k != "anomaly_rule"} == {
        "anomaly_days": [], "new": [], "active": []}


def test_recent_activity_reports_the_rule_that_produced_its_anomaly_days(
        recent_client, client):
    # The suppression is documented on the Methodology tab (issue 156), which prints these
    # two thresholds. Serving them is what keeps the rule in ONE place: a frontend that
    # restated "10x the median, 5% of the catalog" would be a second copy of it, wrong the
    # day this one is tuned. Reported by BOTH clients — the rule is what the endpoint
    # applied, not what it happened to find, so an empty window still states it.
    rule = _feed(recent_client)["anomaly_rule"]
    assert set(rule) == {"median_factor", "catalog_share"}
    assert _feed(client)["anomaly_rule"] == rule
    # And it is the rule that was actually applied here, not a decorative constant: the
    # fixture's re-stamp day covers 60 of 240 CVEs and was suppressed, its merely-busy day
    # covers 11 and was not, so the reported share has to fall between them.
    assert _BUSY_ROWS / _CATALOG_SIZE < rule["catalog_share"] <= _ANOMALY_ROWS / _CATALOG_SIZE
    assert rule["median_factor"] > 1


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
    # Issue 146 promoted the movable backlog — KEV with no patch reference — over overdue,
    # which is true of almost everything. Both are served; the console headlines this one.
    assert stats["kev_unpatched_count"] == 2     # 0002 and 0003 carry no Patch reference
    assert stats["patch_reference_share"] == pytest.approx(0.3333)
    assert stats["scored_coverage_share"] == pytest.approx(0.3333)
    assert stats["max_published_date"] == "2024-03-01"
    assert stats["epss_score_date"] == "2024-03-15"


# --- ETag / cache contract --------------------------------------------------------------

def test_responses_carry_the_snapshot_etag_and_revalidate_to_304(client):
    health = client.get("/health")
    # One validator for the whole API — the endpoints inherit whatever the middleware
    # stamps (the snapshot id and the build id, issue 171), so take it off a response
    # rather than rebuilding it here.
    etag = health.headers["ETag"]
    assert health.json()["snapshot_id"] in etag
    r = client.get("/aggregates/severity-trends")
    assert r.headers["ETag"] == etag
    assert r.headers["Cache-Control"] == "public, no-cache"
    # A conditional GET with the current ETag revalidates cheaply on every new endpoint.
    for path in ("/aggregates/weaknesses", "/aggregates/cwe-top-25",
                 "/aggregates/vendors", "/kev/deadlines", "/activity/recent",
                 "/stats/headline"):
        assert client.get(path, headers={"If-None-Match": etag}).status_code == 304


# --- no snapshot ------------------------------------------------------------------------

def test_endpoints_503_until_a_snapshot_is_published(tmp_path):
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        for path in ("/aggregates/severity-trends", "/aggregates/cwe-top-25",
                     "/aggregates/vendors", "/kev/deadlines", "/activity/recent",
                     "/stats/headline"):
            assert c.get(path).status_code == 503, path
