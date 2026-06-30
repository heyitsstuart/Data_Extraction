"""Tests for the silver MITRE CWE catalog writer — typed atomic Parquet (issue 003).

Mirrors the KEV writer tests: a populated catalog round-trips through Parquet with the
expected schema/types, an empty catalog still writes a typed zero-row file, and the write
is atomic. No network.
"""

import os

import duckdb

from src.silver.cwe_catalog import _CWE_CATALOG_SCHEMA, cwe_catalog_path, write_cwe_catalog


def _entry(cwe_id="CWE-79", **overrides):
    base = {"cwe_id": cwe_id, "name": "Cross-site Scripting",
            "abstraction": "Base", "description": "Improper neutralization of input."}
    base.update(overrides)
    return base


def _read(path):
    con = duckdb.connect()
    try:
        cur = con.execute("SELECT * FROM read_parquet(?)", [path.replace("\\", "/")])
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def _schema(path):
    con = duckdb.connect()
    try:
        return {r[0]: r[1] for r in con.execute(
            "DESCRIBE SELECT * FROM read_parquet(?)", [path.replace("\\", "/")]
        ).fetchall()}
    finally:
        con.close()


def test_populated_catalog_round_trips_with_expected_schema(tmp_path):
    path = write_cwe_catalog([_entry()], silver_root=str(tmp_path))
    assert path == cwe_catalog_path(str(tmp_path))

    rows = _read(path)
    assert rows == [{"cwe_id": "CWE-79", "name": "Cross-site Scripting",
                     "abstraction": "Base",
                     "description": "Improper neutralization of input."}]
    schema = _schema(path)
    assert set(schema) == {c for c, _ in _CWE_CATALOG_SCHEMA}
    assert schema["cwe_id"] == "VARCHAR"
    assert schema["abstraction"] == "VARCHAR"


def test_empty_catalog_writes_a_typed_zero_row_file(tmp_path):
    path = write_cwe_catalog([], silver_root=str(tmp_path))
    assert os.path.exists(path)
    assert _read(path) == []
    assert set(_schema(path)) == {c for c, _ in _CWE_CATALOG_SCHEMA}


def test_write_is_atomic_no_temp_left_behind(tmp_path):
    write_cwe_catalog([_entry()], silver_root=str(tmp_path))
    leftovers = [p for p in os.listdir(tmp_path / "cwe_catalog") if p.startswith(".tmp-")]
    assert leftovers == []


def test_rewrite_replaces_prior_contents(tmp_path):
    write_cwe_catalog([_entry(cwe_id="CWE-79")], silver_root=str(tmp_path))
    write_cwe_catalog([_entry(cwe_id="CWE-89", name="SQL Injection")],
                      silver_root=str(tmp_path))  # full replace
    assert {r["cwe_id"] for r in _read(cwe_catalog_path(str(tmp_path)))} == {"CWE-89"}
