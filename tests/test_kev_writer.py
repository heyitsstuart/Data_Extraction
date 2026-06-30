"""Tests for the silver KEV writer — typed atomic reference Parquet (issue 001).

Mirrors the CPE dictionary writer tests: a populated catalog round-trips through Parquet
with the expected schema/types, an empty catalog still writes a typed zero-row file, and
the write is atomic. No network.
"""

import os

import duckdb

from src.silver.kev import _KEV_SCHEMA, kev_path, write_kev


def _entry(cve_id="CVE-2021-27104", **overrides):
    base = {
        "cve_id": cve_id,
        "vendor_project": "Accellion",
        "product": "FTA",
        "vulnerability_name": "Accellion FTA OS Command Injection",
        "date_added": "2021-11-03",
        "short_description": "OS command injection.",
        "required_action": "Apply updates per vendor instructions.",
        "due_date": "2021-11-17",
        "known_ransomware_use": True,
    }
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
    path = write_kev([_entry()], silver_root=str(tmp_path))
    assert path == kev_path(str(tmp_path))

    rows = _read(path)
    assert len(rows) == 1
    assert rows[0]["cve_id"] == "CVE-2021-27104"
    assert rows[0]["known_ransomware_use"] is True
    assert rows[0]["date_added"] == "2021-11-03"

    # Every declared column is present with its declared type.
    schema = _schema(path)
    assert set(schema) == {c for c, _ in _KEV_SCHEMA}
    assert schema["known_ransomware_use"] == "BOOLEAN"
    assert schema["cve_id"] == "VARCHAR"


def test_empty_catalog_writes_a_typed_zero_row_file(tmp_path):
    path = write_kev([], silver_root=str(tmp_path))
    assert os.path.exists(path)
    assert _read(path) == []
    # The typed columns still exist so the gold build can read_parquet it unconditionally.
    assert set(_schema(path)) == {c for c, _ in _KEV_SCHEMA}


def test_write_is_atomic_no_temp_left_behind(tmp_path):
    write_kev([_entry()], silver_root=str(tmp_path))
    leftovers = [p for p in os.listdir(tmp_path / "kev") if p.startswith(".tmp-")]
    assert leftovers == []


def test_rewrite_replaces_prior_contents(tmp_path):
    write_kev([_entry(cve_id="CVE-2021-27104")], silver_root=str(tmp_path))
    write_kev([_entry(cve_id="CVE-2024-0001")], silver_root=str(tmp_path))  # full replace
    assert {r["cve_id"] for r in _read(kev_path(str(tmp_path)))} == {"CVE-2024-0001"}
