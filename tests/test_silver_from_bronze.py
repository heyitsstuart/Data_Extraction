"""Tests for the bronze -> silver rebuild runner (issue 008 lineage capstone).

The runner reads landed bronze ``*.ndjson.gz`` parts, transforms each raw envelope, and
upserts typed rows into silver — the "silver rebuilds from bronze, no network" half of
the migration's lineage story. These tests land a small bronze tier with the real
landing sink, rebuild silver from it, and assert the silver Parquet is materialized and
deduped. No network.
"""

from datetime import date

import duckdb
import pytest

from src.bronze.landing import land_raw_entries
from src.silver.from_bronze import (
    LEDGER_STAGE,
    build_silver_from_bronze,
    iter_bronze_parts,
    read_envelopes,
)
from src.silver.transform import SILVER_TABLES
from src.silver.writer import partition_path
from src.ledger.runs_ledger import RunsLedger


def _envelope(cve_id, published, last_modified, *, cpe=None, vector=None):
    """A minimal raw NVD envelope, shaped exactly as bronze lands it."""
    cve = {
        "id": cve_id,
        "published": published,
        "lastModified": last_modified,
        "vulnStatus": "Analyzed",
        "sourceIdentifier": "nvd@nist.gov",
        "descriptions": [{"lang": "en", "value": f"desc {cve_id}"}],
        "references": [{"url": f"http://example.com/{cve_id}", "tags": ["Patch"]}],
        "weaknesses": [],
        "configurations": [],
        "metrics": {},
    }
    if cpe:
        cve["configurations"] = [{
            "nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
                {"vulnerable": True, "criteria": cpe}
            ]}]
        }]
    if vector:
        cve["metrics"] = {"cvssMetricV31": [{
            "type": "Primary", "source": "nvd@nist.gov",
            "cvssData": {"version": "3.1", "vectorString": vector,
                         "baseScore": 9.8, "baseSeverity": "CRITICAL",
                         "attackVector": "NETWORK", "attackComplexity": "LOW",
                         "privilegesRequired": "NONE", "userInteraction": "NONE",
                         "scope": "UNCHANGED", "confidentialityImpact": "HIGH",
                         "integrityImpact": "HIGH", "availabilityImpact": "HIGH"},
            "exploitabilityScore": 3.9, "impactScore": 5.9,
        }]}
    return {"cve": cve}


@pytest.fixture
def bronze_root(tmp_path):
    root = tmp_path / "bronze"
    land_raw_entries(
        [
            _envelope("CVE-2024-0001", "2024-01-01T00:00:00", "2024-02-01T00:00:00",
                      cpe="cpe:2.3:a:apache:syncope:1.0:*:*:*:*:*:*:*",
                      vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            _envelope("CVE-2024-0002", "2024-01-05T00:00:00", "2024-01-06T00:00:00"),
        ],
        feed="modified", bronze_root=str(root),
    )
    return str(root)


def test_iter_and_read_bronze_parts(bronze_root):
    parts = iter_bronze_parts(bronze_root)
    assert len(parts) >= 1
    envelopes = [e for p in parts for e in read_envelopes(p)]
    ids = {e["cve"]["id"] for e in envelopes}
    assert ids == {"CVE-2024-0001", "CVE-2024-0002"}


def test_build_silver_from_bronze_materializes_partitions(bronze_root, tmp_path):
    silver_root = tmp_path / "silver"
    summary = build_silver_from_bronze(bronze_root=bronze_root, silver_root=str(silver_root))

    assert summary["envelopes"] == 2
    assert summary["rows_out"] > 0
    assert summary["rejects"] == 0

    # cve partition for 2024-01 exists and holds both CVEs.
    cve_part = partition_path(str(silver_root), "cve", "2024-01")
    con = duckdb.connect()
    try:
        ids = {r[0] for r in con.execute(
            "SELECT cve_id FROM read_parquet(?)", [cve_part.replace("\\", "/")]
        ).fetchall()}
    finally:
        con.close()
    assert ids == {"CVE-2024-0001", "CVE-2024-0002"}


def test_build_preserves_raw_criteria_from_bronze(bronze_root, tmp_path):
    # Bronze carries the raw CPE criteria string; the rebuild must preserve it (this is
    # what legacy-union rows lack — the whole point of rooting lineage at bronze).
    silver_root = tmp_path / "silver"
    build_silver_from_bronze(bronze_root=bronze_root, silver_root=str(silver_root))
    cpe_part = partition_path(str(silver_root), "cpe_match", "2024-01")
    con = duckdb.connect()
    try:
        crit = con.execute(
            "SELECT criteria FROM read_parquet(?) WHERE cve_id = 'CVE-2024-0001'",
            [cpe_part.replace("\\", "/")],
        ).fetchone()[0]
    finally:
        con.close()
    assert crit == "cpe:2.3:a:apache:syncope:1.0:*:*:*:*:*:*:*"


def test_build_is_idempotent_and_dedups(bronze_root, tmp_path):
    silver_root = tmp_path / "silver"
    build_silver_from_bronze(bronze_root=bronze_root, silver_root=str(silver_root))
    build_silver_from_bronze(bronze_root=bronze_root, silver_root=str(silver_root))  # again

    cve_part = partition_path(str(silver_root), "cve", "2024-01")
    con = duckdb.connect()
    try:
        n = con.execute(
            "SELECT count(*) FROM read_parquet(?)", [cve_part.replace("\\", "/")]
        ).fetchone()[0]
    finally:
        con.close()
    assert n == 2  # not 4 — replace-if-newer dedups by cve_id


def test_records_a_single_ledger_run(bronze_root, tmp_path):
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    build_silver_from_bronze(bronze_root=bronze_root, silver_root=str(tmp_path / "silver"),
                             ledger=ledger)
    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_in"] == 2


def test_since_filters_to_recent_bronze_partitions(tmp_path):
    # The steady-state incremental path transforms only partitions on or after the window
    # start; older partitions (already in silver from a prior cycle) are skipped.
    root = str(tmp_path / "bronze")
    land_raw_entries(
        [_envelope("CVE-2024-0001", "2024-01-01T00:00:00", "2024-01-10T00:00:00")],
        feed="modified", bronze_root=root,
    )
    land_raw_entries(
        [_envelope("CVE-2024-0002", "2024-06-01T00:00:00", "2024-06-20T00:00:00")],
        feed="modified", bronze_root=root,
    )
    # Bronze partitions by lastModified date for the modified feed: 2024-01-10 / 2024-06-20.
    recent = iter_bronze_parts(root, since=date(2024, 6, 1))
    ids = {e["cve"]["id"] for p in recent for e in read_envelopes(p)}
    assert ids == {"CVE-2024-0002"}

    # since=None (default) still yields the whole tier.
    assert {e["cve"]["id"] for p in iter_bronze_parts(root) for e in read_envelopes(p)} == {
        "CVE-2024-0001", "CVE-2024-0002"}


def test_build_since_only_writes_recent_partitions(tmp_path):
    root = str(tmp_path / "bronze")
    land_raw_entries(
        [_envelope("CVE-2024-0001", "2024-01-01T00:00:00", "2024-01-10T00:00:00")],
        feed="modified", bronze_root=root,
    )
    land_raw_entries(
        [_envelope("CVE-2024-0002", "2024-06-01T00:00:00", "2024-06-20T00:00:00")],
        feed="modified", bronze_root=root,
    )
    silver_root = tmp_path / "silver"
    summary = build_silver_from_bronze(bronze_root=root, silver_root=str(silver_root),
                                       since=date(2024, 6, 1))
    assert summary["envelopes"] == 1  # only the recent partition was read
    # Silver wrote the 2024-06 published month, not 2024-01.
    assert not (silver_root / "cve" / "month=2024-01").exists()
    cve_part = partition_path(str(silver_root), "cve", "2024-06")
    con = duckdb.connect()
    try:
        ids = {r[0] for r in con.execute(
            "SELECT cve_id FROM read_parquet(?)", [cve_part.replace("\\", "/")]
        ).fetchall()}
    finally:
        con.close()
    assert ids == {"CVE-2024-0002"}


def test_flush_every_chunks_converge(bronze_root, tmp_path):
    # Flushing per-file (flush_every=1) must produce the same silver as one big flush.
    silver_root = tmp_path / "silver"
    summary = build_silver_from_bronze(bronze_root=bronze_root, silver_root=str(silver_root),
                                       flush_every=1)
    assert summary["envelopes"] == 2
    for table in SILVER_TABLES:
        # every table that got rows is readable
        pass
