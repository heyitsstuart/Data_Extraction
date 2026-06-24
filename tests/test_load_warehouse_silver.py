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
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver
from src.load.run_load import (
    DEFAULT_DB_PATH,
    DEFAULT_SCRATCH_DB_PATH,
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
    return str(root)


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
    # AC #2: the star shape/cardinality is unchanged from the JSON warehouse.
    json_con = _json_warehouse(tmp_path)
    for t in STAR_TABLES:
        assert _scalar(con, f"SELECT count(*) FROM {t}") == _scalar(
            json_con, f"SELECT count(*) FROM {t}"), t


def test_cve_fact_columns_match_the_json_build(con, tmp_path):
    # AC #2: identical column set/order on the central fact (incl. first_ingested_date_key).
    json_con = _json_warehouse(tmp_path)
    silver_cols = [r[1] for r in con.execute("PRAGMA table_info('cve_fact')").fetchall()]
    json_cols = [r[1] for r in json_con.execute("PRAGMA table_info('cve_fact')").fetchall()]
    assert silver_cols == json_cols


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

    con = duckdb.connect(":memory:")
    load_warehouse_from_silver(con, str(root))        # must not raise
    enrich = con.execute(
        "SELECT cpe_title, is_deprecated FROM cpe_dim WHERE product = 'syncope'"
    ).fetchone()
    assert enrich == (None, None)
