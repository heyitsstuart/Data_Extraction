"""Tests for the gold build reading silver Parquet (issue 007).

Issue 007 points the existing DuckDB star + marts at the silver tier: a near 1:1
``read_json_auto`` -> ``read_parquet`` swap that keeps the two-layer shape, the md5
surrogate keys, the single-transaction idempotent rebuild, and the no-API property —
but builds into a *scratch* warehouse so the live one is untouched.

The fixtures below are the same legacy-internal records the JSON-store warehouse test
uses; here they are materialized into a real silver tier (via the legacy->silver
transform + the silver writer + the cpe dictionary writer) and the warehouse is built
from that Parquet. So these tests also exercise the 006 union path end to end. No
network.
"""

import json

import duckdb
import pytest

from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.cwe_catalog import write_cwe_catalog
from src.silver.epss import write_epss
from src.silver.kev import write_kev
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver
from src.load.run_load import (
    DEFAULT_DB_PATH,
    DEFAULT_SCRATCH_DB_PATH,
    MART_VIEWS,
    STAR_TABLES,
    _SILVER_SCHEMA_PATH,
    _render_silver,
    _split_statements,
    load_warehouse,
    load_warehouse_from_silver,
    run_from_silver,
)

# Reuse the exact legacy-shape fixtures the JSON warehouse test is built on.
from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT


def _json_warehouse(tmp_path):
    """Build the warehouse from the JSON stores on the same fixtures (the parity oracle)."""
    d = tmp_path / "processed"
    d.mkdir()
    (d / "cve_store.json").write_text(json.dumps(_CVE), encoding="utf-8")
    (d / "cpe_store.json").write_text(json.dumps(_CPE), encoding="utf-8")
    (d / "cvss_store.json").write_text(json.dumps(_CVSS), encoding="utf-8")
    (d / "cpe_dictionary_store.json").write_text(json.dumps(_CPE_DICT), encoding="utf-8")
    con = duckdb.connect(":memory:")
    load_warehouse(con, str(d))
    return con


@pytest.fixture
def silver_root(tmp_path):
    root = tmp_path / "silver"
    records = transform_legacy_records(_CVE, _CPE, _CVSS)
    write_silver(records, silver_root=str(root))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(root))
    write_kev([], silver_root=str(root))          # empty by default; populated in KEV tests
    write_epss([], silver_root=str(root))         # empty by default; populated in EPSS tests
    write_cwe_catalog([], silver_root=str(root))  # empty by default; populated in CWE tests
    return str(root)


# EPSS scores for CVE-2024-0001 (the other CVEs have no score, to exercise the NULL fold).
_EPSS = [{"cve_id": "CVE-2024-0001", "epss_score": 0.97531,
          "epss_percentile": 0.99012, "score_date": "2024-03-15"}]

# A CWE catalog covering CWE-79 only; the fixtures' bridge also has CWE-89 (unmatched ->
# NULL attributes), exercising the coverage-gap-stays-visible path.
_CWE_CATALOG = [{"cwe_id": "CWE-79", "name": "Cross-site Scripting",
                 "abstraction": "Base",
                 "description": "Improper neutralization of input during web page gen."}]


# A KEV catalog marking CVE-2024-0001 as known-exploited (ransomware) with CISA dates.
_KEV = [{
    "cve_id": "CVE-2024-0001",
    "vendor_project": "Apache",
    "product": "Syncope",
    "vulnerability_name": "Apache Syncope RCE",
    "date_added": "2024-02-10",
    "short_description": "Remote code execution in Apache Syncope.",
    "required_action": "Apply updates per vendor instructions.",
    "due_date": "2024-02-24",
    "known_ransomware_use": True,
}]


@pytest.fixture
def con(silver_root):
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    return connection


def _scalar(con, sql):
    return con.execute(sql).fetchone()[0]


def test_cve_fact_built_from_silver_has_one_row_per_cve(con):
    assert _scalar(con, "SELECT count(*) FROM cve_fact") == 3
    assert _scalar(con, "SELECT count(*) FROM cve_fact WHERE cve_id = 'CVE-2024-0003'") == 1


def test_md5_keys_are_identical_to_the_json_build(con, tmp_path):
    # AC #4: surrogate keys are computed identically, so the silver star's key sets
    # match the JSON star's exactly (parity verifiable for the migration cutover).
    json_con = _json_warehouse(tmp_path)
    for table, key in [("cpe_dim", "cpe_key"), ("cvss_dim", "cvss_key")]:
        silver_keys = {r[0] for r in con.execute(f"SELECT {key} FROM {table}").fetchall()}
        json_keys = {r[0] for r in json_con.execute(f"SELECT {key} FROM {table}").fetchall()}
        assert silver_keys == json_keys, table
    # Bridges resolve their recomputed keys into the dims (no orphans).
    for child, key, parent in [
        ("cve_cpe_bridge", "cpe_key", "cpe_dim"),
        ("cve_cvss_bridge", "cvss_key", "cvss_dim"),
    ]:
        assert _scalar(
            con,
            f"SELECT count(*) FROM {child} c LEFT JOIN {parent} p USING ({key}) "
            f"WHERE p.{key} IS NULL",
        ) == 0


def test_star_row_counts_match_the_json_build(con, tmp_path):
    # The shared star shape/cardinality is unchanged from the JSON warehouse. kev_dim is a
    # silver-only enrichment table (issue 001) the legacy JSON build does not produce, so
    # it is excluded from this parity comparison.
    json_con = _json_warehouse(tmp_path)
    for t in (t for t in STAR_TABLES if t != "kev_dim"):
        assert _scalar(con, f"SELECT count(*) FROM {t}") == _scalar(
            json_con, f"SELECT count(*) FROM {t}"), t


def test_cve_fact_columns_are_a_superset_of_the_json_build(con, tmp_path):
    # The silver cve_fact keeps every JSON-build column (shape parity) and adds the KEV
    # signal columns (issue 001), which the legacy JSON build is not back-ported to.
    json_con = _json_warehouse(tmp_path)
    silver_cols = [r[1] for r in con.execute("PRAGMA table_info('cve_fact')").fetchall()]
    json_cols = [r[1] for r in json_con.execute("PRAGMA table_info('cve_fact')").fetchall()]
    # JSON columns are a prefix of the silver columns (KEV + EPSS columns appended).
    assert silver_cols[:len(json_cols)] == json_cols
    assert silver_cols[len(json_cols):] == [
        "is_kev", "kev_date_added", "kev_due_date", "known_ransomware_use",
        "epss_score", "epss_percentile", "epss_score_date",
    ]


def test_headline_cvss_rule_preserved(con):
    # The Primary/newest-version headline rule survives the swap.
    assert con.execute(
        "SELECT base_score, base_severity, attack_vector FROM cve_fact "
        "WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone() == (9.8, "CRITICAL", "NETWORK")
    # No Primary -> NULL headline (no Secondary fallback).
    assert con.execute(
        "SELECT base_score FROM cve_fact WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone() == (None,)


def test_cpe_dim_enrichment_from_silver_dictionary(con):
    rows = dict(con.execute("SELECT product, cpe_title FROM cpe_dim").fetchall())
    assert rows == {"syncope": "Apache Syncope", "ubuntu": "Ubuntu Linux"}
    dep = dict(con.execute("SELECT product, is_deprecated FROM cpe_dim").fetchall())
    assert dep == {"syncope": False, "ubuntu": True}


def test_first_ingested_date_key_is_null_gap(con):
    # Documented gap: silver carries no first_ingested, so the column is kept (shape
    # parity) but NULL — unlike the JSON build which populates it.
    assert _scalar(con, "SELECT count(*) FROM cve_fact WHERE first_ingested_date_key IS NOT NULL") == 0


def test_load_from_silver_is_idempotent(con, silver_root):
    before = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in STAR_TABLES}
    load_warehouse_from_silver(con, silver_root)  # full rebuild a second time
    after = {t: _scalar(con, f"SELECT count(*) FROM {t}") for t in STAR_TABLES}
    assert before == after


def test_silver_schema_reads_no_json_stores():
    # AC #1: the executable gold build reads silver Parquet only — no read_json of the
    # JSON stores. Inspect the rendered, comment-stripped statements (prose comments may
    # still mention read_json when describing the swap).
    statements = _split_statements(_render_silver(_SILVER_SCHEMA_PATH, "/tmp/silver"))
    executable = "\n".join(statements)
    assert "read_json" not in executable
    assert "_store.json" not in executable
    assert "read_parquet" in executable
    assert "/tmp/silver" in executable  # the silver path was substituted in


def test_run_from_silver_targets_scratch_and_leaves_live_untouched(tmp_path):
    # AC #5: the build targets a scratch warehouse; the live warehouse is not touched.
    root = tmp_path / "silver"
    records = transform_legacy_records(_CVE, _CPE, _CVSS)
    write_silver(records, silver_root=str(root))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(root))

    write_kev([], silver_root=str(root))
    write_epss([], silver_root=str(root))
    write_cwe_catalog([], silver_root=str(root))

    live = tmp_path / "warehouse.duckdb"
    live.write_bytes(b"LIVE-SENTINEL")          # stand-in for the authoritative warehouse
    scratch = tmp_path / "warehouse_scratch.duckdb"

    counts = run_from_silver(silver_dir=str(root), db_path=str(scratch))

    assert scratch.exists()
    assert counts["cve_fact"] == 3
    assert live.read_bytes() == b"LIVE-SENTINEL"     # live warehouse untouched
    # The default scratch path is distinct from the live warehouse path.
    assert DEFAULT_SCRATCH_DB_PATH != DEFAULT_DB_PATH


def test_load_tolerates_empty_silver_dictionary(tmp_path):
    # No titles harvested yet: an empty dictionary dataset must still load, with cpe_dim
    # title/deprecation LEFT JOINing to NULL (missing, never a sentinel).
    root = tmp_path / "silver"
    records = transform_legacy_records(_CVE, _CPE, _CVSS)
    write_silver(records, silver_root=str(root))
    write_cpe_dictionary([], silver_root=str(root))   # empty catalog
    write_kev([], silver_root=str(root))              # empty KEV catalog
    write_epss([], silver_root=str(root))             # empty EPSS catalog
    write_cwe_catalog([], silver_root=str(root))      # empty CWE catalog

    con = duckdb.connect(":memory:")
    load_warehouse_from_silver(con, str(root))        # must not raise
    enrich = con.execute(
        "SELECT cpe_title, is_deprecated FROM cpe_dim WHERE product = 'syncope'"
    ).fetchone()
    assert enrich == (None, None)


# --- KEV fold-in (issue 001) ----------------------------------------------------------

@pytest.fixture
def kev_con(silver_root):
    """Warehouse rebuilt from silver with CVE-2024-0001 marked known-exploited."""
    write_kev(_KEV, silver_root=silver_root)
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    return connection


def test_kev_dim_is_registered_in_star_tables():
    assert "kev_dim" in STAR_TABLES


def test_kev_signals_fold_onto_cve_fact(kev_con):
    # The known-exploited CVE carries the signals as raw DATE attributes + booleans.
    row = kev_con.execute(
        "SELECT is_kev, kev_date_added, kev_due_date, known_ransomware_use "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert row[0] is True
    assert str(row[1]) == "2024-02-10"          # kev_date_added cast to a real DATE
    assert str(row[2]) == "2024-02-24"          # kev_due_date cast to a real DATE
    assert row[3] is True                       # known_ransomware_use

    # KEV dates are real DATE columns (exact SLA/overdue math), not strings.
    types = {r[1]: r[2] for r in kev_con.execute("PRAGMA table_info('cve_fact')").fetchall()}
    assert types["kev_date_added"] == "DATE"
    assert types["kev_due_date"] == "DATE"


def test_cve_absent_from_kev_folds_to_false_null_and_is_not_dropped(kev_con):
    # CVE-2024-0002 is not in KEV: FALSE/NULL signals, but still present in cve_fact.
    row = kev_con.execute(
        "SELECT is_kev, kev_date_added, kev_due_date, known_ransomware_use "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone()
    assert row == (False, None, None, False)
    assert _scalar(kev_con, "SELECT count(*) FROM cve_fact") == 3  # no rows dropped


def test_kev_dim_holds_descriptive_text_keyed_by_cve(kev_con):
    rows = kev_con.execute(
        "SELECT vulnerability_name, short_description, required_action "
        "FROM kev_dim WHERE cve_id = 'CVE-2024-0001'"
    ).fetchall()
    assert rows == [("Apache Syncope RCE",
                     "Remote code execution in Apache Syncope.",
                     "Apply updates per vendor instructions.")]
    # Only known-exploited CVEs are in kev_dim; a non-KEV CVE is absent.
    assert _scalar(kev_con,
                   "SELECT count(*) FROM kev_dim WHERE cve_id = 'CVE-2024-0002'") == 0


def test_empty_kev_folds_all_cves_to_not_kev(con):
    # The default fixture writes an empty KEV catalog: every CVE is is_kev=FALSE, no
    # rows dropped, and kev_dim is an empty (but present) table.
    assert _scalar(con, "SELECT count(*) FROM cve_fact WHERE is_kev") == 0
    assert _scalar(con, "SELECT count(*) FROM cve_fact") == 3
    assert _scalar(con, "SELECT count(*) FROM kev_dim") == 0


# --- EPSS fold-in (issue 002) ---------------------------------------------------------

@pytest.fixture
def epss_con(silver_root):
    """Warehouse rebuilt from silver with an EPSS score on CVE-2024-0001 only."""
    write_epss(_EPSS, silver_root=silver_root)
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    return connection


def test_epss_signals_fold_onto_cve_fact(epss_con):
    row = epss_con.execute(
        "SELECT epss_score, epss_percentile, epss_score_date "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert row[0] == 0.97531
    assert row[1] == 0.99012
    assert str(row[2]) == "2024-03-15"          # epss_score_date cast to a real DATE

    # epss_score_date is a real DATE column; the scores are DOUBLEs.
    types = {r[1]: r[2] for r in epss_con.execute("PRAGMA table_info('cve_fact')").fetchall()}
    assert types["epss_score_date"] == "DATE"
    assert types["epss_score"] == "DOUBLE"


def test_cve_absent_from_epss_folds_to_null_and_is_not_dropped(epss_con):
    # CVE-2024-0002 has no EPSS row: NULL scores, but still present in cve_fact.
    row = epss_con.execute(
        "SELECT epss_score, epss_percentile, epss_score_date "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone()
    assert row == (None, None, None)
    assert _scalar(epss_con, "SELECT count(*) FROM cve_fact") == 3  # no rows dropped


def test_empty_epss_folds_all_cves_to_null(con):
    # The default fixture writes an empty EPSS catalog: every CVE has NULL scores and no
    # rows are dropped.
    assert _scalar(con, "SELECT count(*) FROM cve_fact WHERE epss_score IS NOT NULL") == 0
    assert _scalar(con, "SELECT count(*) FROM cve_fact") == 3


# --- CWE catalog enrichment of cwe_dim (issue 003) ------------------------------------

@pytest.fixture
def cwe_con(silver_root):
    """Warehouse rebuilt from silver with a CWE catalog covering CWE-79 only."""
    write_cwe_catalog(_CWE_CATALOG, silver_root=silver_root)
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    return connection


def test_cwe_dim_gains_name_abstraction_description(cwe_con):
    cols = [r[1] for r in cwe_con.execute("PRAGMA table_info('cwe_dim')").fetchall()]
    assert cols == ["cwe_id", "cwe_name", "abstraction", "description"]


def test_cwe_dim_matched_id_is_enriched(cwe_con):
    row = cwe_con.execute(
        "SELECT cwe_name, abstraction, description FROM cwe_dim WHERE cwe_id = 'CWE-79'"
    ).fetchone()
    assert row == ("Cross-site Scripting", "Base",
                   "Improper neutralization of input during web page gen.")


def test_cwe_dim_unmatched_id_keeps_null_attributes_and_is_not_dropped(cwe_con):
    # CWE-89 is in the bridge but not in the catalog -> present with NULL attributes.
    row = cwe_con.execute(
        "SELECT cwe_name, abstraction, description FROM cwe_dim WHERE cwe_id = 'CWE-89'"
    ).fetchone()
    assert row == (None, None, None)
    # Both distinct bridge CWEs remain in the dim (one per cwe_id, no multiplication).
    assert _scalar(cwe_con, "SELECT count(*) FROM cwe_dim") == 2


def test_empty_cwe_catalog_leaves_all_attributes_null(con):
    # The default fixture writes an empty CWE catalog: every cwe_dim row keeps NULL
    # attributes and no rows are dropped.
    assert _scalar(con, "SELECT count(*) FROM cwe_dim WHERE cwe_name IS NOT NULL") == 0
    assert _scalar(con, "SELECT count(*) FROM cwe_dim") == 2


# --- weakness_mart (issue 004) --------------------------------------------------------

@pytest.fixture
def weakness_con(silver_root):
    """Warehouse rebuilt from silver with KEV + EPSS + CWE-catalog all populated, so the
    weakness mart's KEV/EPSS/name measures are exercised. CVE-2024-0001 is known-exploited,
    EPSS-scored, and carries CWE-79 (Primary) + CWE-89 (Secondary); CVE-2024-0002 carries
    CWE-79 (Primary) but has no Primary CVSS / KEV / EPSS (the NULL-signal contributor)."""
    write_kev(_KEV, silver_root=silver_root)
    write_epss(_EPSS, silver_root=silver_root)
    write_cwe_catalog(_CWE_CATALOG, silver_root=silver_root)
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    return connection


def test_weakness_mart_registered_in_mart_views():
    assert "weakness_mart" in MART_VIEWS


def test_weakness_mart_shape(weakness_con):
    cols = [r[1] for r in weakness_con.execute(
        "PRAGMA table_info('weakness_mart')").fetchall()]
    assert cols == [
        "cwe_id", "cwe_name", "abstraction", "year",
        "cve_count", "avg_base_score", "max_base_score",
        "kev_share", "avg_epss_score", "exploit_ref_share",
    ]


def test_weakness_mart_grain_is_one_row_per_cwe_year(weakness_con):
    # Grain (cwe_id, year): no duplicate (cwe_id, year) pairs. The fixtures have CWE-79 and
    # CWE-89, both in publication year 2024 -> exactly two rows.
    total = _scalar(weakness_con, "SELECT count(*) FROM weakness_mart")
    distinct = _scalar(
        weakness_con, "SELECT count(*) FROM (SELECT DISTINCT cwe_id, year FROM weakness_mart)")
    assert total == distinct == 2


def test_weakness_mart_cwe79_measures(weakness_con):
    # CWE-79 spans CVE-2024-0001 (scored 9.8, KEV, EPSS 0.97531, has Exploit ref) and
    # CVE-2024-0002 (no Primary CVSS / KEV / EPSS / exploit ref) -> shares are 0.5.
    row = weakness_con.execute(
        "SELECT cwe_name, abstraction, year, cve_count, avg_base_score, max_base_score, "
        "kev_share, avg_epss_score, exploit_ref_share "
        "FROM weakness_mart WHERE cwe_id = 'CWE-79'"
    ).fetchone()
    assert row == (
        "Cross-site Scripting", "Base", 2024,
        2,          # both CVEs counted (the NULL-signal one is kept)
        9.8,        # avg over the single scored CVE (NULL drops out of avg)
        9.8,        # max
        0.5,        # 1 of 2 CVEs in KEV
        0.9753,     # avg EPSS over the single scored CVE
        0.5,        # 1 of 2 CVEs has an exploit reference
    )


def test_weakness_mart_unnamed_cwe_still_appears(weakness_con):
    # CWE-89 is in the bridge but absent from the MITRE catalog -> it still appears, with a
    # NULL cwe_name (coverage gap stays visible), covering only CVE-2024-0001.
    row = weakness_con.execute(
        "SELECT cwe_name, abstraction, cve_count, kev_share, exploit_ref_share "
        "FROM weakness_mart WHERE cwe_id = 'CWE-89'"
    ).fetchone()
    assert row == (None, None, 1, 1.0, 1.0)


def test_weakness_mart_keeps_null_signal_cve_in_count(weakness_con):
    # CVE-2024-0002 (CWE-79) has no Primary CVSS, no KEV, no EPSS — it must still be counted
    # under CWE-79, so coverage gaps are visible rather than silently truncated.
    assert _scalar(
        weakness_con, "SELECT cve_count FROM weakness_mart WHERE cwe_id = 'CWE-79'") == 2


def test_weakness_mart_absent_from_empty_default_signals(con):
    # With the default (empty KEV/EPSS/CWE) fixture, the mart still builds: every CVE with a
    # CWE contributes, shares fold to 0.0, and EPSS averages to NULL.
    row = con.execute(
        "SELECT cve_count, kev_share, avg_epss_score, exploit_ref_share "
        "FROM weakness_mart WHERE cwe_id = 'CWE-79'"
    ).fetchone()
    assert row == (2, 0.0, None, 0.5)  # 0001 still has its Exploit reference tag


# --- remediation_mart (issue 005) -----------------------------------------------------

# A KEV catalog exercising all three overdue-cohort branches against the fixtures:
#   0001 - past due, but HAS a Patch reference -> excluded (already remediable)
#   0002 - past due, NO references (no patch)  -> counts (the urgent backlog)
#   0003 - due far in the future, no patch     -> excluded (not yet overdue)
# 2020/2999 due dates keep "past due" deterministic regardless of the rebuild date.
_KEV_OVERDUE = [
    {"cve_id": "CVE-2024-0001", "vendor_project": "Apache", "product": "Syncope",
     "vulnerability_name": "Apache Syncope RCE", "date_added": "2024-02-10",
     "short_description": "RCE.", "required_action": "Patch.",
     "due_date": "2020-01-01", "known_ransomware_use": True},
    {"cve_id": "CVE-2024-0002", "vendor_project": "X", "product": "Y",
     "vulnerability_name": "Overdue no-patch", "date_added": "2024-01-10",
     "short_description": "Overdue.", "required_action": "Patch.",
     "due_date": "2020-01-01", "known_ransomware_use": False},
    {"cve_id": "CVE-2024-0003", "vendor_project": "Z", "product": "W",
     "vulnerability_name": "Not yet due", "date_added": "2024-03-05",
     "short_description": "Future.", "required_action": "Patch.",
     "due_date": "2999-01-01", "known_ransomware_use": False},
]


@pytest.fixture
def remediation_con(silver_root):
    """Warehouse rebuilt from silver with the overdue-cohort KEV catalog above."""
    write_kev(_KEV_OVERDUE, silver_root=silver_root)
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    return connection


def test_remediation_mart_registered_in_mart_views():
    assert "remediation_mart" in MART_VIEWS


def test_remediation_mart_shape(remediation_con):
    cols = [r[1] for r in remediation_con.execute(
        "PRAGMA table_info('remediation_mart')").fetchall()]
    assert cols == [
        "year", "month", "base_severity", "has_patch_ref", "has_vendor_advisory",
        "cve_count", "avg_base_score", "kev_overdue_no_patch",
    ]


def test_remediation_mart_grain_keeps_all_cves(remediation_con):
    # Grain (published month x severity x has_patch_ref x has_vendor_advisory). The three
    # fixture CVEs land in three distinct cohorts; no CVE is dropped (NULL severity kept).
    total = _scalar(remediation_con, "SELECT count(*) FROM remediation_mart")
    distinct = _scalar(remediation_con, "SELECT count(*) FROM (SELECT DISTINCT "
                       "year, month, base_severity, has_patch_ref, has_vendor_advisory "
                       "FROM remediation_mart)")
    assert total == distinct == 3
    assert _scalar(remediation_con, "SELECT sum(cve_count) FROM remediation_mart") == 3
    # The unscored CVEs keep NULL-severity rows (coverage gap visible).
    assert _scalar(remediation_con,
                   "SELECT count(*) FROM remediation_mart WHERE base_severity IS NULL") == 2


def test_remediation_mart_kev_overdue_no_patch_measure(remediation_con):
    # Only CVE-2024-0002 (in KEV, past due, no patch) is in the urgent backlog. 0001 is past
    # due but has a Patch reference (excluded); 0003 is not yet due (excluded).
    assert _scalar(remediation_con,
                   "SELECT sum(kev_overdue_no_patch) FROM remediation_mart") == 1
    # It sits in 0002's cohort: 2024-01, NULL severity, no patch, no vendor advisory.
    overdue = remediation_con.execute(
        "SELECT year, month, cve_count, kev_overdue_no_patch FROM remediation_mart "
        "WHERE kev_overdue_no_patch > 0"
    ).fetchall()
    assert overdue == [(2024, 1, 1, 1)]
    # 0001's cohort (has patch) contributes zero to the overdue backlog despite being KEV.
    assert _scalar(remediation_con, "SELECT kev_overdue_no_patch FROM remediation_mart "
                   "WHERE has_patch_ref") == 0


def test_remediation_mart_volume_and_severity(remediation_con):
    # 0001 is the only scored CVE: its cohort carries avg severity 9.8; unscored cohorts NULL.
    row = remediation_con.execute(
        "SELECT cve_count, avg_base_score FROM remediation_mart "
        "WHERE base_severity = 'CRITICAL'"
    ).fetchone()
    assert row == (1, 9.8)


def test_remediation_mart_empty_kev_has_no_overdue(con):
    # The default fixture writes an empty KEV catalog: no CVE is overdue, but volume rows
    # (all three CVEs) are still present.
    assert _scalar(con, "SELECT sum(kev_overdue_no_patch) FROM remediation_mart") == 0
    assert _scalar(con, "SELECT sum(cve_count) FROM remediation_mart") == 3


# --- cve_catalog_mart (issue 006) -----------------------------------------------------
# Reuses the weakness_con fixture (KEV + EPSS + CWE catalog all populated), so the wide
# serving row carries real KEV/EPSS/primary-CWE values.

def test_cve_catalog_mart_registered_in_mart_views():
    assert "cve_catalog_mart" in MART_VIEWS


def test_cve_catalog_mart_is_one_row_per_cve(weakness_con):
    # Every cve_fact row appears exactly once, including CVE-2024-0003 (no CPE/CWE/CVSS/KEV).
    assert _scalar(weakness_con, "SELECT count(*) FROM cve_catalog_mart") == 3
    assert _scalar(weakness_con, "SELECT count(DISTINCT cve_id) FROM cve_catalog_mart") == 3
    assert _scalar(weakness_con, "SELECT count(*) FROM cve_catalog_mart") == \
        _scalar(weakness_con, "SELECT count(*) FROM cve_fact")


def test_cve_catalog_mart_list_columns_render_as_lists(weakness_con):
    # cwe_ids and top_vendors are DuckDB LIST columns queryable element-wise.
    types = {r[1]: r[2] for r in weakness_con.execute(
        "PRAGMA table_info('cve_catalog_mart')").fetchall()}
    assert types["cwe_ids"] == "VARCHAR[]"
    assert types["top_vendors"] == "VARCHAR[]"
    row = weakness_con.execute(
        "SELECT cwe_ids, top_vendors FROM cve_catalog_mart WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert row[0] == ["CWE-79", "CWE-89"]         # all cwe_ids, sorted
    assert row[1] == ["apache", "linux"]          # distinct affected vendors


def test_cve_catalog_mart_no_cwe_or_vendor_yields_empty_lists(weakness_con):
    # CVE-2024-0003 has no CWE and no CPE: empty lists (not NULL), and it is not dropped.
    row = weakness_con.execute(
        "SELECT cwe_ids, top_vendors, primary_cwe_id FROM cve_catalog_mart "
        "WHERE cve_id = 'CVE-2024-0003'"
    ).fetchone()
    assert row == ([], [], None)


def test_cve_catalog_mart_primary_cwe(weakness_con):
    # The primary CWE (id + readable name) is surfaced for the list/detail view.
    rows = dict(weakness_con.execute(
        "SELECT cve_id, primary_cwe_id FROM cve_catalog_mart"
    ).fetchall())
    assert rows == {"CVE-2024-0001": "CWE-79", "CVE-2024-0002": "CWE-79",
                    "CVE-2024-0003": None}
    name = _scalar(weakness_con, "SELECT primary_cwe_name FROM cve_catalog_mart "
                   "WHERE cve_id = 'CVE-2024-0001'")
    assert name == "Cross-site Scripting"


def test_cve_catalog_mart_kev_epss_and_descriptive_text(weakness_con):
    # The known-exploited CVE carries KEV signals + descriptive text and EPSS scores.
    row = weakness_con.execute(
        "SELECT is_kev, known_ransomware_use, epss_score, epss_percentile, "
        "kev_vulnerability_name, kev_required_action "
        "FROM cve_catalog_mart WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert row == (True, True, 0.97531, 0.99012,
                   "Apache Syncope RCE", "Apply updates per vendor instructions.")
    # A CVE absent from KEV/EPSS has FALSE/NULL signals but is still present.
    row2 = weakness_con.execute(
        "SELECT is_kev, epss_score, kev_vulnerability_name "
        "FROM cve_catalog_mart WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone()
    assert row2 == (False, None, None)
