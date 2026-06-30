"""Tests for the silver EPSS writer — typed atomic Parquet, filtered to known CVEs.

Issue 002. The writer keeps only scores whose cve_id is present in the silver ``cve``
dataset (referenced-only), writes the latest snapshot atomically, and writes a typed
zero-row file when the filtered result is empty. Tests seed a small silver ``cve`` dataset
and drive the writer through a temp silver root. No network.
"""

import os

import duckdb

from src.silver.epss import _EPSS_SCHEMA, epss_path, known_cve_ids, write_epss
from src.silver.transform import SilverRecords
from src.silver.writer import write_silver


def _seed_cve(silver_root, cve_ids, month="2024-01"):
    """Write a minimal silver cve dataset containing the given cve_ids."""
    rec = SilverRecords()
    for cve_id in cve_ids:
        rec.cve.append({"cve_id": cve_id, "description": "",
                        "published": f"{month}-01T00:00:00", "last_modified": None,
                        "vuln_status": None, "source_identifier": None, "month": month})
    write_silver(rec, silver_root=str(silver_root))


def _score(cve_id, epss=0.5, percentile=0.6, score_date="2024-03-15"):
    return {"cve_id": cve_id, "epss_score": epss,
            "epss_percentile": percentile, "score_date": score_date}


def _read(silver_root):
    con = duckdb.connect()
    try:
        cur = con.execute("SELECT * FROM read_parquet(?)",
                          [epss_path(str(silver_root)).replace("\\", "/")])
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def _schema(silver_root):
    con = duckdb.connect()
    try:
        return {r[0]: r[1] for r in con.execute(
            "DESCRIBE SELECT * FROM read_parquet(?)",
            [epss_path(str(silver_root)).replace("\\", "/")]
        ).fetchall()}
    finally:
        con.close()


def test_known_cve_ids_reads_the_silver_cve_dataset(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001", "CVE-2024-0002"])
    assert known_cve_ids(str(tmp_path)) == {"CVE-2024-0001", "CVE-2024-0002"}


def test_known_cve_ids_empty_when_no_cve_dataset(tmp_path):
    assert known_cve_ids(str(tmp_path)) == set()


def test_populated_round_trips_with_expected_schema(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    written = write_epss([_score("CVE-2024-0001", epss=0.00095, percentile=0.25)],
                         silver_root=str(tmp_path))
    assert written == 1

    rows = _read(tmp_path)
    assert rows == [{"cve_id": "CVE-2024-0001", "epss_score": 0.00095,
                     "epss_percentile": 0.25, "score_date": "2024-03-15"}]
    schema = _schema(tmp_path)
    assert set(schema) == {c for c, _ in _EPSS_SCHEMA}
    assert schema["epss_score"] == "DOUBLE"
    assert schema["cve_id"] == "VARCHAR"


def test_filters_to_cve_ids_present_in_silver(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001", "CVE-2024-0002"])
    # EPSS publishes scores for many CVEs; only the two in silver are kept.
    written = write_epss([
        _score("CVE-2024-0001"),
        _score("CVE-2099-9999"),   # not in silver -> filtered out
        _score("CVE-2024-0002"),
    ], silver_root=str(tmp_path))
    assert written == 2
    assert {r["cve_id"] for r in _read(tmp_path)} == {"CVE-2024-0001", "CVE-2024-0002"}


def test_empty_input_writes_typed_zero_row_file(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    written = write_epss([], silver_root=str(tmp_path))
    assert written == 0
    assert _read(tmp_path) == []
    assert set(_schema(tmp_path)) == {c for c, _ in _EPSS_SCHEMA}


def test_all_filtered_out_still_writes_typed_zero_row_file(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    written = write_epss([_score("CVE-2099-9999")], silver_root=str(tmp_path))  # none known
    assert written == 0
    assert _read(tmp_path) == []
    assert set(_schema(tmp_path)) == {c for c, _ in _EPSS_SCHEMA}


def test_write_is_atomic_no_temp_left_behind(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    write_epss([_score("CVE-2024-0001")], silver_root=str(tmp_path))
    leftovers = [p for p in os.listdir(tmp_path / "epss") if p.startswith(".tmp-")]
    assert leftovers == []


def test_rewrite_keeps_latest_snapshot_only(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    write_epss([_score("CVE-2024-0001", epss=0.10, score_date="2024-03-15")],
               silver_root=str(tmp_path))
    write_epss([_score("CVE-2024-0001", epss=0.90, score_date="2024-03-16")],
               silver_root=str(tmp_path))  # newer snapshot fully replaces the prior
    rows = _read(tmp_path)
    assert len(rows) == 1
    assert rows[0]["epss_score"] == 0.90
    assert rows[0]["score_date"] == "2024-03-16"
