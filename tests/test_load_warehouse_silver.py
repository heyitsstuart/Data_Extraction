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
from datetime import date, timedelta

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
    build_marts,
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
        "secondary_base_score", "secondary_base_severity", "secondary_cvss_version",
        "secondary_source_identifier", "secondary_scorer_count", "score_provenance",
        "effective_base_severity", "effective_base_score",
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


# --------------------------------------------------------------- secondary CVSS (issue 158)
#
# The fixtures cover all three provenance cases exactly once:
#   0001 - Primary v3.1 (9.8) AND Secondary v3.1 (9.9)  -> NVD, with a disagreeing secondary
#   0002 - Secondary v3.1 (5.4) only                    -> SECONDARY_ONLY
#   0003 - no CVSS at all                               -> NONE


def test_secondary_cvss_does_not_leak_into_the_nvd_headline(con):
    # The whole point of keeping the folds separate: adding the secondary columns must not
    # restate a single published severity number. 0002 has a 5.4 MEDIUM secondary and its
    # headline stays NULL; 0001's headline stays NVD's 9.8, not the vendor's higher 9.9.
    assert con.execute(
        "SELECT base_score, base_severity FROM cve_fact WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone() == (None, None)
    assert con.execute(
        "SELECT base_score FROM cve_fact WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone() == (9.8,)


def test_secondary_columns_folded_alongside_the_headline(con):
    # Populated for every CVE that has a Secondary row -- including 0001, which HAS an NVD
    # headline -- so a detail view can show the two sources disagreeing (9.8 vs 9.9).
    assert con.execute(
        "SELECT secondary_base_score, secondary_base_severity, secondary_cvss_version, "
        "secondary_source_identifier, secondary_scorer_count "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone() == (9.9, "CRITICAL", "3.1", "vendor@x.com", 1)
    assert con.execute(
        "SELECT secondary_base_score, secondary_base_severity, secondary_source_identifier "
        "FROM cve_fact WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone() == (5.4, "MEDIUM", "vendor@x.com")
    # No secondary anywhere -> NULL score (null-not-sentinel) but a truthful 0 count.
    assert con.execute(
        "SELECT secondary_base_score, secondary_scorer_count FROM cve_fact "
        "WHERE cve_id = 'CVE-2024-0003'"
    ).fetchone() == (None, 0)


def test_score_provenance_draws_the_three_way_distinction(con):
    # The column issue 158 exists for: "no NVD score" and "no score anywhere" stop being
    # the same answer.
    assert dict(con.execute(
        "SELECT cve_id, score_provenance FROM cve_fact"
    ).fetchall()) == {
        "CVE-2024-0001": "NVD",
        "CVE-2024-0002": "SECONDARY_ONLY",
        "CVE-2024-0003": "NONE",
    }


def test_score_provenance_partitions_cve_fact_exactly(con):
    # Total function: every CVE lands in exactly one bucket, and the buckets agree with the
    # NULL-headline definition they replace (so unscored_count stays reconcilable).
    assert _scalar(con, "SELECT count(*) FROM cve_fact WHERE score_provenance IS NULL") == 0
    assert _scalar(
        con,
        "SELECT count(*) FROM cve_fact WHERE (base_score IS NULL) "
        "<> (score_provenance IN ('SECONDARY_ONLY', 'NONE'))",
    ) == 0
    # 'NONE' means no CVSS row reaches the bridge either -- not merely no headline.
    assert _scalar(
        con,
        "SELECT count(*) FROM cve_fact f WHERE f.score_provenance = 'NONE' "
        "AND EXISTS (SELECT 1 FROM cve_cvss_bridge b WHERE b.cve_id = f.cve_id)",
    ) == 0


def test_effective_score_is_the_best_available_rating(con):
    # Retrieval's column: NVD's rating where there is one, the CNA's where there is not,
    # NULL only when nobody scored it. 0001 keeps NVD's 9.8 even though its vendor said 9.9.
    assert dict(con.execute(
        "SELECT cve_id, effective_base_severity FROM cve_fact"
    ).fetchall()) == {
        "CVE-2024-0001": "CRITICAL",   # NVD's
        "CVE-2024-0002": "MEDIUM",     # the vendor's; NVD has none
        "CVE-2024-0003": None,         # nobody's
    }
    assert dict(con.execute(
        "SELECT cve_id, effective_base_score FROM cve_fact"
    ).fetchall()) == {
        "CVE-2024-0001": 9.8, "CVE-2024-0002": 5.4, "CVE-2024-0003": None,
    }


def test_effective_score_never_overrides_nvd(con):
    # It is COALESCE, not "pick the highest": where NVD has ruled, NVD's number stands even
    # when a vendor scored the CVE higher (9.9 here). Recall widens; attribution does not move.
    assert _scalar(
        con,
        "SELECT count(*) FROM cve_fact WHERE base_score IS NOT NULL "
        "AND effective_base_score IS DISTINCT FROM base_score",
    ) == 0
    # And it is populated exactly when the CVE has a score from someone.
    assert _scalar(
        con,
        "SELECT count(*) FROM cve_fact "
        "WHERE (effective_base_score IS NULL) <> (score_provenance = 'NONE')",
    ) == 0


def test_aggregate_marts_stay_on_the_nvd_headline(con):
    # The measures/retrieval split: a mart whose definition moves is worthless for a trend,
    # so the aggregate marts must NOT have grown an effective column.
    for mart in ("severity_trends_mart", "remediation_mart", "headline_stats_mart"):
        cols = [r[1] for r in con.execute(f"PRAGMA table_info('{mart}')").fetchall()]
        assert not [c for c in cols if c.startswith("effective_")], mart
    # ...while every row-grain serving mart carries it, since each backs a filterable list.
    for mart in ("cve_catalog_mart", "product_lookup_mart",
                 "kev_deadline_mart", "recent_activity_mart"):
        cols = [r[1] for r in con.execute(f"PRAGMA table_info('{mart}')").fetchall()]
        assert "effective_base_severity" in cols, mart
        assert "score_provenance" in cols, mart


def test_secondary_scaffold_is_not_published(con):
    # Like headline_cvss: a build scaffold, dropped before the star is handed over.
    tables = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
    assert "secondary_cvss" not in tables
    assert "headline_cvss" not in tables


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


def test_cve_catalog_mart_carries_published_date_as_a_real_date(weakness_con):
    # issue 147: the mart resolves the YYYYMMDD key to a real DATE beside it, so no consumer
    # re-derives the date string by slicing the integer. Same type as recent_activity_mart /
    # kev_deadline_mart expose, so DATE handling is uniform across marts, the JSON API and
    # the Parquet bundle.
    types = {r[1]: r[2] for r in weakness_con.execute(
        "PRAGMA table_info('cve_catalog_mart')").fetchall()}
    assert types["published_date"] == "DATE"
    rows = dict(weakness_con.execute(
        "SELECT cve_id, published_date FROM cve_catalog_mart"
    ).fetchall())
    assert rows == {"CVE-2024-0001": date(2024, 1, 1),
                    "CVE-2024-0002": date(2024, 1, 5),
                    "CVE-2024-0003": date(2024, 3, 1)}
    # The key stays alongside it — existing consumers (and the year filter) are unaffected.
    assert _scalar(weakness_con, "SELECT published_date_key FROM cve_catalog_mart "
                   "WHERE cve_id = 'CVE-2024-0001'") == 20240101


def test_cve_catalog_mart_published_date_is_null_when_key_does_not_resolve(weakness_con):
    # The date_dim join is a LEFT JOIN: a CVE whose published_date_key has no date_dim row
    # keeps a NULL published_date and stays in the mart (null-not-sentinel; never dropped).
    weakness_con.execute(
        "INSERT INTO cve_fact (cve_id, published_date_key) VALUES ('CVE-2024-9999', 19000101)")
    build_marts(weakness_con)
    row = weakness_con.execute(
        "SELECT published_date_key, published_date FROM cve_catalog_mart "
        "WHERE cve_id = 'CVE-2024-9999'"
    ).fetchone()
    assert row == (19000101, None)


# --- product_lookup_mart (issue 118) --------------------------------------------------
# The "is my version of product X affected?" serving table: one row per (vendor, product,
# cve_id, version window) off cve_cpe_bridge -> cpe_dim -> cve_fact. Reuses the KEV+EPSS+CWE
# fixture (weakness_con) to exercise the folded KEV/EPSS signals on a real product row.

def test_product_lookup_mart_registered_in_mart_views():
    assert "product_lookup_mart" in MART_VIEWS


def test_product_lookup_mart_shape(con):
    cols = [r[1] for r in con.execute(
        "PRAGMA table_info('product_lookup_mart')").fetchall()]
    assert cols == [
        "vendor", "product", "version", "cve_id", "cpe_title",
        "version_start_including", "version_start_excluding",
        "version_end_including", "version_end_excluding",
        "base_score", "base_severity",
        "effective_base_severity", "effective_base_score", "score_provenance",
        "is_kev", "epss_score",
        "has_patch_ref", "published_year",
    ]


def test_product_lookup_mart_grain_is_one_row_per_product_cve_window(con):
    # The fixtures have three (vendor, product, version, cve_id, window) rows: syncope<-0001,
    # syncope<-0002, ubuntu<-0001. CVE-2024-0003 has no CPE, so it is absent (this mart is
    # CPE-driven by construction). Grain uniqueness: no duplicate tuples.
    total = _scalar(con, "SELECT count(*) FROM product_lookup_mart")
    distinct = _scalar(con, "SELECT count(*) FROM (SELECT DISTINCT vendor, product, version, "
                       "cve_id, version_start_including, version_start_excluding, "
                       "version_end_including, version_end_excluding FROM product_lookup_mart)")
    assert total == distinct == 3


def test_product_lookup_mart_pinned_versions_do_not_collide(tmp_path):
    # Two exact-version CPEs of the same product/CVE (both with all-NULL range bounds) must
    # stay two distinct grain rows — the pinned `version` token disambiguates them, so the
    # grain does not collapse to one row (issue 118 grain integrity).
    cves = [{"cve_id": "CVE-VER-0001", "descriptions": "v", "published": "2024-06-01T00:00:00",
             "vuln_status": "Analyzed", "source_identifier": "nvd@nist.gov",
             "references": [], "cwe": []}]
    base = {"part": "APPLICATION", "vendor": "acme", "product": "widget", "update": "ANY",
            "edition": "ANY", "target_software": "ANY", "target_hardware": "ANY",
            "version_start_including": None, "version_start_excluding": None,
            "version_end_including": None, "version_end_excluding": None, "is_vulnerable": True}
    cpes = [{"cve_id": "CVE-VER-0001", "version": "1.0", **base},
            {"cve_id": "CVE-VER-0001", "version": "2.0", **base}]
    root = tmp_path / "ver_silver"
    write_silver(transform_legacy_records(cves, cpes, []), silver_root=str(root))
    write_cpe_dictionary([], silver_root=str(root))
    write_kev([], silver_root=str(root))
    write_epss([], silver_root=str(root))
    write_cwe_catalog([], silver_root=str(root))
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, str(root))
    versions = [r[0] for r in connection.execute(
        "SELECT version FROM product_lookup_mart WHERE cve_id = 'CVE-VER-0001' ORDER BY version"
    ).fetchall()]
    assert versions == ["1.0", "2.0"]


def test_product_lookup_mart_carries_windows_verbatim_and_measures(con):
    # ubuntu<-0001 carries the version window verbatim from the bridge and the headline
    # severity/score + patch flag + published year off cve_fact.
    row = con.execute(
        "SELECT cpe_title, version_start_including, version_start_excluding, "
        "version_end_including, version_end_excluding, base_score, base_severity, "
        "has_patch_ref, published_year FROM product_lookup_mart "
        "WHERE vendor = 'linux' AND product = 'ubuntu'"
    ).fetchone()
    assert row == ("Ubuntu Linux", "20.04", None, None, "22.10", 9.8, "CRITICAL", True, 2024)


def test_product_lookup_mart_null_window_and_null_signal_cohort_kept(con):
    # syncope<-0002 has no version window (all four bounds NULL, null-not-sentinel), no
    # headline CVSS (NULL score/severity), and no patch reference — it still appears.
    row = con.execute(
        "SELECT version_start_including, version_start_excluding, version_end_including, "
        "version_end_excluding, base_score, base_severity, is_kev, epss_score, has_patch_ref "
        "FROM product_lookup_mart WHERE product = 'syncope' AND cve_id = 'CVE-2024-0002'"
    ).fetchone()
    assert row == (None, None, None, None, None, None, False, None, False)


def test_product_lookup_mart_folds_kev_and_epss_signals(weakness_con):
    # With KEV+EPSS populated, the known-exploited/scored CVE's product rows carry the signals.
    rows = weakness_con.execute(
        "SELECT is_kev, epss_score FROM product_lookup_mart WHERE cve_id = 'CVE-2024-0001' "
        "ORDER BY vendor"
    ).fetchall()
    # Two product rows for 0001 (syncope + ubuntu), both carrying the folded signals.
    assert rows == [(True, 0.97531), (True, 0.97531)]


# --- product_index_mart (issue 138) ---------------------------------------------------
# The product-suggestions index: one row per distinct (vendor, product) in
# product_lookup_mart, with cve_count / kev_cve_count for autocomplete ranking. Kept tiny
# so keystroke-cadence suggest queries never scan the big lookup mart.

def test_product_index_mart_registered_in_mart_views():
    assert "product_index_mart" in MART_VIEWS


def test_product_index_mart_shape(con):
    cols = [r[1] for r in con.execute(
        "PRAGMA table_info('product_index_mart')").fetchall()]
    assert cols == ["vendor", "product", "cve_count", "kev_cve_count"]


def test_product_index_mart_grain_is_one_row_per_vendor_product(con):
    # The fixtures hold two distinct products: apache/syncope (affected by 0001 and 0002)
    # and linux/ubuntu (affected by 0001). One row each, regardless of how many CVE/window
    # rows the lookup mart carries for them.
    rows = con.execute(
        "SELECT vendor, product, cve_count FROM product_index_mart "
        "ORDER BY vendor, product").fetchall()
    assert rows == [("apache", "syncope", 2), ("linux", "ubuntu", 1)]


def test_product_index_mart_counts_distinct_cves_not_window_rows(tmp_path):
    # Two pinned-version rows of the same (product, CVE) in the lookup mart must count as
    # ONE CVE in the index — the count is of distinct CVEs, not grain rows.
    cves = [{"cve_id": "CVE-VER-0001", "descriptions": "v", "published": "2024-06-01T00:00:00",
             "vuln_status": "Analyzed", "source_identifier": "nvd@nist.gov",
             "references": [], "cwe": []}]
    base = {"part": "APPLICATION", "vendor": "acme", "product": "widget", "update": "ANY",
            "edition": "ANY", "target_software": "ANY", "target_hardware": "ANY",
            "version_start_including": None, "version_start_excluding": None,
            "version_end_including": None, "version_end_excluding": None, "is_vulnerable": True}
    cpes = [{"cve_id": "CVE-VER-0001", "version": "1.0", **base},
            {"cve_id": "CVE-VER-0001", "version": "2.0", **base}]
    root = tmp_path / "idx_silver"
    write_silver(transform_legacy_records(cves, cpes, []), silver_root=str(root))
    write_cpe_dictionary([], silver_root=str(root))
    write_kev([], silver_root=str(root))
    write_epss([], silver_root=str(root))
    write_cwe_catalog([], silver_root=str(root))
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, str(root))
    assert connection.execute(
        "SELECT vendor, product, cve_count FROM product_index_mart").fetchall() == [
        ("acme", "widget", 1)]


def test_product_index_mart_kev_count_zero_without_catalog(con):
    # Empty KEV catalog: every product's kev_cve_count is 0 (a real count of an empty
    # cohort, not NULL — nothing is missing here, there simply are no KEV CVEs).
    rows = con.execute("SELECT kev_cve_count FROM product_index_mart").fetchall()
    assert rows == [(0,), (0,)]


def test_product_index_mart_counts_kev_cves(weakness_con):
    # CVE-2024-0001 is KEV and affects both products; 0002 (syncope-only) is not. So both
    # products count exactly one KEV CVE.
    rows = weakness_con.execute(
        "SELECT vendor, product, kev_cve_count FROM product_index_mart "
        "ORDER BY vendor, product").fetchall()
    assert rows == [("apache", "syncope", 1), ("linux", "ubuntu", 1)]


# --- kev_deadline_mart (issue 119) ----------------------------------------------------
# The vulnerability manager's daily worklist: one row per KEV CVE with the remediation
# deadline maths. Reuses the _KEV_OVERDUE fixture (0001/0002 past due, 0003 due 2999) so the
# overdue-vs-not-yet-due branches are deterministic regardless of the rebuild date.

@pytest.fixture
def kev_deadline_con(silver_root):
    write_kev(_KEV_OVERDUE, silver_root=silver_root)
    write_epss(_EPSS, silver_root=silver_root)   # EPSS on 0001 only, to exercise the fold
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    return connection


def test_kev_deadline_mart_registered_in_mart_views():
    assert "kev_deadline_mart" in MART_VIEWS


def test_kev_deadline_mart_shape(kev_deadline_con):
    cols = [r[1] for r in kev_deadline_con.execute(
        "PRAGMA table_info('kev_deadline_mart')").fetchall()]
    assert cols == [
        "cve_id", "kev_date_added", "kev_due_date", "days_until_due", "is_overdue",
        "known_ransomware_use", "base_severity", "base_score",
        "effective_base_severity", "effective_base_score", "score_provenance",
        "epss_score", "epss_band",
        "has_patch_ref", "vulnerability_name", "short_description", "required_action",
    ]


def test_kev_deadline_mart_grain_is_one_row_per_kev_cve(kev_deadline_con):
    # All three fixture CVEs are in the overdue-cohort KEV catalog -> exactly three rows.
    total = _scalar(kev_deadline_con, "SELECT count(*) FROM kev_deadline_mart")
    distinct = _scalar(kev_deadline_con,
                       "SELECT count(DISTINCT cve_id) FROM kev_deadline_mart")
    assert total == distinct == 3
    # Only KEV CVEs are present (parity with cve_fact.is_kev).
    assert total == _scalar(kev_deadline_con, "SELECT count(*) FROM cve_fact WHERE is_kev")


def test_kev_deadline_mart_overdue_vs_not_yet_due(kev_deadline_con):
    # 0001/0002 due 2020 -> overdue, negative days_until_due; 0003 due 2999 -> not overdue,
    # large positive days_until_due. Evaluated against CURRENT_DATE at rebuild.
    rows = dict(kev_deadline_con.execute(
        "SELECT cve_id, is_overdue FROM kev_deadline_mart").fetchall())
    assert rows == {"CVE-2024-0001": True, "CVE-2024-0002": True, "CVE-2024-0003": False}
    overdue_days = _scalar(kev_deadline_con,
                           "SELECT days_until_due FROM kev_deadline_mart WHERE cve_id = 'CVE-2024-0002'")
    future_days = _scalar(kev_deadline_con,
                          "SELECT days_until_due FROM kev_deadline_mart WHERE cve_id = 'CVE-2024-0003'")
    assert overdue_days < 0 and future_days > 0


def test_kev_deadline_mart_carries_signals_and_descriptive_text(kev_deadline_con):
    # 0001: ransomware, CRITICAL/9.8, EPSS scored, HAS a patch ref, and the KEV prose.
    row = kev_deadline_con.execute(
        "SELECT known_ransomware_use, base_severity, base_score, epss_score, has_patch_ref, "
        "vulnerability_name, required_action FROM kev_deadline_mart WHERE cve_id = 'CVE-2024-0001'"
    ).fetchone()
    assert row == (True, "CRITICAL", 9.8, 0.97531, True, "Apache Syncope RCE", "Patch.")
    # 0002: unscored (NULL severity/score), no EPSS, no patch ref, not ransomware — kept.
    row2 = kev_deadline_con.execute(
        "SELECT known_ransomware_use, base_severity, base_score, epss_score, has_patch_ref "
        "FROM kev_deadline_mart WHERE cve_id = 'CVE-2024-0002'"
    ).fetchone()
    assert row2 == (False, None, None, None, False)


def test_kev_deadline_mart_bands_the_epss_probability(kev_deadline_con):
    # Issue 146: EPSS is bucketed into four near-equal bands at 0.90 / 0.50 / 0.10, because
    # the raw probability's 180-row wall of "1.000" ranked nothing. The band is canonical
    # (built here, not derived per request) since it is time-invariant: an EPSS score and
    # its band change together, at rebuild. Ordinal, so `ORDER BY epss_band DESC` is the
    # ranking — the *words* for the bands are the frontend's business, the boundaries are
    # this mart's, and neither is restated in the other layer.
    bands = dict(kev_deadline_con.execute(
        "SELECT cve_id, epss_band FROM kev_deadline_mart").fetchall())
    assert bands["CVE-2024-0001"] == 3          # 0.97531 -> the top band
    # A KEV CVE with no EPSS at all keeps a NULL band: unscored is not "the lowest band".
    assert bands["CVE-2024-0002"] is None


@pytest.mark.parametrize("score,band", [
    (0.995, 3), (0.90, 3), (0.8999, 2), (0.50, 2), (0.4999, 1),
    (0.10, 1), (0.0999, 0), (0.0, 0),
])
def test_kev_deadline_mart_band_boundaries_are_inclusive_at_the_cut(silver_root, score, band):
    # The cuts themselves, pinned: each boundary belongs to the band above it, so a score
    # of exactly 0.90 is VERY HIGH and 0.8999 is not.
    write_kev(_KEV_OVERDUE, silver_root=silver_root)
    write_epss([{"cve_id": "CVE-2024-0001", "epss_score": score,
                 "epss_percentile": 0.5, "score_date": "2024-03-15"}],
               silver_root=silver_root)
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, silver_root)
    assert _scalar(connection,
                   "SELECT epss_band FROM kev_deadline_mart WHERE cve_id = 'CVE-2024-0001'"
                   ) == band


def test_kev_deadline_mart_empty_kev_is_empty(con):
    # The default fixture writes an empty KEV catalog: no KEV CVEs, so the worklist is empty
    # (but the table is present).
    assert _scalar(con, "SELECT count(*) FROM kev_deadline_mart") == 0


# --- recent_activity_mart (issue 120) -------------------------------------------------
# The homepage "what's new and dangerous" feed: one row per CVE published or last-modified
# inside a trailing window (default 30 days), evaluated vs CURRENT_DATE at rebuild. The 2024
# fixtures are far outside any current window, so this needs its own recently-dated silver.

def _recent_silver(tmp_path, cves):
    root = tmp_path / "recent_silver"
    records = transform_legacy_records(cves, [], [])
    write_silver(records, silver_root=str(root))
    write_cpe_dictionary([], silver_root=str(root))
    write_kev([], silver_root=str(root))
    write_epss([], silver_root=str(root))
    write_cwe_catalog([], silver_root=str(root))
    connection = duckdb.connect(":memory:")
    load_warehouse_from_silver(connection, str(root))
    return connection


def _iso(d):
    return d.isoformat() + "T00:00:00"


def test_recent_activity_mart_registered_in_mart_views():
    assert "recent_activity_mart" in MART_VIEWS


def test_recent_activity_mart_shape(con):
    cols = [r[1] for r in con.execute(
        "PRAGMA table_info('recent_activity_mart')").fetchall()]
    assert cols == [
        "cve_id", "activity_kind", "published_date", "last_modified_date",
        "base_severity",
        "effective_base_severity", "effective_base_score", "score_provenance",
        "attack_vector", "is_kev", "epss_score",
    ]


def test_recent_activity_mart_window_membership_and_kind(tmp_path):
    today = date.today()
    cves = [
        # Published 5 days ago, never modified -> inside window, kind 'new'.
        {"cve_id": "CVE-REC-NEW", "descriptions": "x", "published": _iso(today - timedelta(days=5)),
         "vuln_status": "Analyzed", "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
        # Published 100 days ago (outside) but modified 3 days ago -> inside via modified,
        # kind 'modified'.
        {"cve_id": "CVE-REC-MOD", "descriptions": "y", "published": _iso(today - timedelta(days=100)),
         "last_modified": _iso(today - timedelta(days=3)), "vuln_status": "Modified",
         "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
        # Published 200 days ago, modified 150 days ago -> both outside -> excluded.
        {"cve_id": "CVE-REC-OLD", "descriptions": "z", "published": _iso(today - timedelta(days=200)),
         "last_modified": _iso(today - timedelta(days=150)), "vuln_status": "Analyzed",
         "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
    ]
    rec_con = _recent_silver(tmp_path, cves)
    rows = dict(rec_con.execute(
        "SELECT cve_id, activity_kind FROM recent_activity_mart").fetchall())
    # Only the two in-window CVEs appear; the old one is excluded.
    assert rows == {"CVE-REC-NEW": "new", "CVE-REC-MOD": "modified"}


def test_recent_activity_mart_window_is_substitutable(tmp_path):
    # The window length is a substitutable constant: widen it to 300 days and the "old" CVE
    # (modified 150 days ago) now falls inside.
    from src.load.run_load import build_star_from_silver, build_marts
    today = date.today()
    cves = [
        {"cve_id": "CVE-REC-OLD", "descriptions": "z", "published": _iso(today - timedelta(days=200)),
         "last_modified": _iso(today - timedelta(days=150)), "vuln_status": "Analyzed",
         "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
    ]
    root = tmp_path / "recent_silver_wide"
    write_silver(transform_legacy_records(cves, [], []), silver_root=str(root))
    write_cpe_dictionary([], silver_root=str(root))
    write_kev([], silver_root=str(root))
    write_epss([], silver_root=str(root))
    write_cwe_catalog([], silver_root=str(root))

    connection = duckdb.connect(":memory:")
    connection.execute("BEGIN TRANSACTION")
    build_star_from_silver(connection, str(root))
    build_marts(connection, str(root), recent_window_days=300)
    connection.execute("COMMIT")
    assert _scalar(connection,
                   "SELECT count(*) FROM recent_activity_mart WHERE cve_id = 'CVE-REC-OLD'") == 1


def test_recent_activity_mart_excludes_stale_fixtures(con):
    # The default fixtures (published/modified in 2024) are far outside a 30-day window, so
    # the feed is empty — nothing recent to show.
    assert _scalar(con, "SELECT count(*) FROM recent_activity_mart") == 0


def test_recent_activity_mart_carries_signals(tmp_path):
    today = date.today()
    cves = [
        {"cve_id": "CVE-REC-NEW", "descriptions": "x", "published": _iso(today - timedelta(days=2)),
         "vuln_status": "Analyzed", "source_identifier": "nvd@nist.gov", "references": [], "cwe": []},
    ]
    rec_con = _recent_silver(tmp_path, cves)
    # No CVSS/KEV/EPSS -> NULL signals, but the row is kept (coverage gap visible).
    row = rec_con.execute(
        "SELECT base_severity, attack_vector, is_kev, epss_score "
        "FROM recent_activity_mart WHERE cve_id = 'CVE-REC-NEW'"
    ).fetchone()
    assert row == (None, None, False, None)


# --- headline_stats_mart (issue 121) --------------------------------------------------
# A single wide row of site-wide KPIs for the landing page + a freshness indicator.

def test_headline_stats_mart_registered_in_mart_views():
    assert "headline_stats_mart" in MART_VIEWS


def test_headline_stats_mart_is_exactly_one_row(con):
    assert _scalar(con, "SELECT count(*) FROM headline_stats_mart") == 1


def test_headline_stats_mart_shape(con):
    cols = [r[1] for r in con.execute(
        "PRAGMA table_info('headline_stats_mart')").fetchall()]
    assert cols == [
        "total_cves", "critical_count", "high_count", "medium_count", "low_count",
        "unscored_count", "secondary_only_count", "no_score_anywhere_count",
        "kev_count", "kev_overdue_count", "kev_unpatched_count",
        "patch_reference_share", "scored_coverage_share", "max_published_date",
        "epss_score_date",
    ]


def test_headline_stats_mart_counts_reconcile_and_shares(con):
    # Fixtures (default empty KEV/EPSS): 0001 CRITICAL (scored, has patch), 0002/0003 unscored.
    row = con.execute(
        "SELECT total_cves, critical_count, high_count, medium_count, low_count, "
        "unscored_count, kev_count, kev_overdue_count, patch_reference_share, "
        "scored_coverage_share FROM headline_stats_mart"
    ).fetchone()
    (total, crit, high, med, low, unscored, kev, kev_overdue,
     patch_share, scored_share) = row
    assert total == 3
    assert (crit, high, med, low, unscored) == (1, 0, 0, 0, 2)
    # Severity buckets (incl. the explicit unscored bucket) reconcile with the row count.
    assert crit + high + med + low + unscored == total
    assert (kev, kev_overdue) == (0, 0)
    assert patch_share == 0.3333    # 1 of 3 CVEs carries a Patch reference
    assert scored_share == 0.3333   # 1 of 3 CVEs has a headline CVSS score


def test_headline_stats_mart_splits_the_unscored_bucket(con):
    # Issue 158: the unscored bucket keeps its meaning AND its value (nothing published
    # shifts), and splits into the two cases it was conflating -- 0002 is scored by a vendor,
    # only 0003 has no score anywhere.
    unscored, secondary_only, none_anywhere = con.execute(
        "SELECT unscored_count, secondary_only_count, no_score_anywhere_count "
        "FROM headline_stats_mart"
    ).fetchone()
    assert (unscored, secondary_only, none_anywhere) == (2, 1, 1)
    assert secondary_only + none_anywhere == unscored


def test_headline_stats_mart_freshness_and_kev(kev_deadline_con):
    # Freshness marks: max published date across the catalog + the EPSS score date. KEV
    # counts come from the overdue-cohort fixture (all three CVEs KEV; two past due).
    row = kev_deadline_con.execute(
        "SELECT kev_count, kev_overdue_count, max_published_date, epss_score_date "
        "FROM headline_stats_mart"
    ).fetchone()
    kev, kev_overdue, max_pub, epss_date = row
    assert kev == 3
    assert kev_overdue == 2                    # 0001 + 0002 are past their 2020 due date
    assert str(max_pub) == "2024-03-01"        # latest published fixture date
    assert str(epss_date) == "2024-03-15"      # the EPSS snapshot's score date


def test_headline_stats_mart_counts_the_unpatched_kev_backlog(kev_deadline_con):
    # Issue 146 retired "KEV overdue" as a KPI — true for 99.6% of the real catalog, a
    # wolf-cry — in favour of the KEV backlog that can actually move: KEV CVEs with no
    # patch reference. Both measures are kept in the mart (overdue is still true per-row
    # context); only the headline promotion changed.
    kev, overdue, unpatched = kev_deadline_con.execute(
        "SELECT kev_count, kev_overdue_count, kev_unpatched_count FROM headline_stats_mart"
    ).fetchone()
    assert (kev, overdue) == (3, 2)
    assert unpatched == 2       # 0002 and 0003 carry no Patch reference; 0001 does


def test_headline_stats_mart_unpatched_kev_never_accuses_an_unknown_flag(con):
    # `has_patch_ref` is a proxy — absence of a patch *reference*, owned in the KPI label —
    # so the count is of CVEs KNOWN to have none. With no KEV catalog there is no backlog:
    # a real zero over an empty cohort, not missing data.
    assert _scalar(con, "SELECT kev_unpatched_count FROM headline_stats_mart") == 0


def test_headline_stats_mart_freshness_null_when_no_epss(con):
    # With the default (empty) EPSS catalog, the EPSS freshness mark is NULL, not a sentinel.
    assert _scalar(con, "SELECT epss_score_date FROM headline_stats_mart") is None
