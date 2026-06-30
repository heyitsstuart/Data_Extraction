"""Tests for the migration validation harness (issue 008).

Materializes a real silver tier from the legacy fixtures, builds scratch gold from it,
and validates against a checkpoint derived (the way the pipeline derives it) from the
legacy store lengths and against a legacy warehouse built from the same fixtures. No
network.
"""

import json

import duckdb
import pytest

from src.load.run_load import load_warehouse
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.cwe_catalog import write_cwe_catalog
from src.silver.epss import write_epss
from src.silver.kev import write_kev
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver
from src.migrate.checkpoint import Checkpoint
from src.migrate.validate import (
    CHECKPOINT_TO_STAR,
    check_counts,
    spot_check_md5,
    validate_migration,
)

from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT


@pytest.fixture
def silver_dir(tmp_path):
    root = tmp_path / "silver"
    records = transform_legacy_records(_CVE, _CPE, _CVSS)
    write_silver(records, silver_root=str(root))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(root))
    write_kev([], silver_root=str(root))          # silver-only KEV catalog (issue 001)
    write_epss([], silver_root=str(root))         # silver-only EPSS catalog (issue 002)
    write_cwe_catalog([], silver_root=str(root))  # silver-only CWE catalog (issue 003)
    return str(root)


@pytest.fixture
def processed_dir(tmp_path):
    """The legacy JSON stores + a checkpoint derived from their lengths (the oracle)."""
    d = tmp_path / "processed"
    d.mkdir()
    (d / "cve_store.json").write_text(json.dumps(_CVE), encoding="utf-8")
    (d / "cpe_store.json").write_text(json.dumps(_CPE), encoding="utf-8")
    (d / "cvss_store.json").write_text(json.dumps(_CVSS), encoding="utf-8")
    (d / "cpe_dictionary_store.json").write_text(json.dumps(_CPE_DICT), encoding="utf-8")
    (d / "checkpoint.json").write_text(json.dumps({
        "lastUpdatedAt": "2026-06-21T00:00:00+00:00",
        "totalCVEs": len(_CVE), "totalCPEs": len(_CPE), "totalCVSS": len(_CVSS),
    }), encoding="utf-8")
    return str(d)


@pytest.fixture
def live_warehouse(tmp_path, processed_dir):
    """A legacy warehouse built from the JSON stores (the md5 parity oracle)."""
    path = tmp_path / "warehouse.duckdb"
    con = duckdb.connect(str(path))
    load_warehouse(con, processed_dir)
    con.close()
    return str(path)


# ---- pure count logic -------------------------------------------------------------

def test_check_counts_passes_on_exact_match():
    cp = Checkpoint(3, 3, 4)
    results = check_counts({"cve_fact": 3, "cve_cpe_bridge": 3, "cve_cvss_bridge": 4}, cp)
    assert [r.measure for r in results] == ["CVE", "CPE", "CVSS"]
    assert all(r.ok for r in results)
    assert all(r.delta == 0 for r in results)


def test_check_counts_flags_mismatch():
    cp = Checkpoint(3, 3, 4)
    results = check_counts({"cve_fact": 3, "cve_cpe_bridge": 99, "cve_cvss_bridge": 4}, cp)
    cpe = next(r for r in results if r.measure == "CPE")
    assert not cpe.ok
    assert cpe.delta == 96


def test_check_counts_respects_tolerance():
    cp = Checkpoint(100, 100, 100)
    results = check_counts({"cve_fact": 102, "cve_cpe_bridge": 100, "cve_cvss_bridge": 100},
                           cp, tolerance=5)
    assert all(r.ok for r in results)  # +2 within tolerance 5


def test_check_counts_superset_accepts_positive_delta_rejects_shortfall():
    cp = Checkpoint(100, 100, 100)
    # All actuals >= expected -> OK in superset mode (a fresher capture).
    over = check_counts({"cve_fact": 113, "cve_cpe_bridge": 40000, "cve_cvss_bridge": 100},
                        cp, allow_superset=True)
    assert all(r.ok for r in over)
    # A shortfall is still a failure even in superset mode (that would be data loss).
    short = check_counts({"cve_fact": 99, "cve_cpe_bridge": 100, "cve_cvss_bridge": 100},
                         cp, allow_superset=True)
    assert not next(r for r in short if r.measure == "CVE").ok


def test_checkpoint_to_star_maps_three_grains():
    assert {m for m, _, _ in CHECKPOINT_TO_STAR} == {"CVE", "CPE", "CVSS"}
    assert {t for _, _, t in CHECKPOINT_TO_STAR} == {
        "cve_fact", "cve_cpe_bridge", "cve_cvss_bridge"}


# ---- md5 spot-check ---------------------------------------------------------------

def test_spot_check_md5_detects_divergent_key():
    con = duckdb.connect(":memory:")
    con.execute("ATTACH ':memory:' AS legacy")
    # Identical identity, different key -> a mismatch must be reported.
    for schema, key in [("main", "AAA"), ("legacy", "BBB")]:
        con.execute(
            f"CREATE TABLE {schema}.cpe_dim AS SELECT '{key}' AS cpe_key, "
            "'a' AS part, 'v' AS vendor, 'p' AS product, '1' AS version, "
            "'*' AS \"update\", '*' AS edition, '*' AS target_software, '*' AS target_hardware"
        )
        con.execute(
            f"CREATE TABLE {schema}.cvss_dim AS SELECT 'K' AS cvss_key, "
            "'3.1' AS cvss_version, 'VEC' AS vector_string"
        )
    results = spot_check_md5(con, base="main", other="legacy")
    cpe = next(r for r in results if r.table == "cpe_dim")
    assert cpe.checked == 1 and cpe.mismatches == 1 and not cpe.ok
    cvss = next(r for r in results if r.table == "cvss_dim")
    assert cvss.checked == 1 and cvss.mismatches == 0 and cvss.ok


# ---- end-to-end validation --------------------------------------------------------

def test_validate_passes_and_leaves_live_untouched(silver_dir, processed_dir,
                                                   live_warehouse, tmp_path):
    scratch = tmp_path / "warehouse_scratch.duckdb"
    before = (tmp_path / "warehouse.duckdb").read_bytes()

    report = validate_migration(
        silver_dir=silver_dir, processed_dir=processed_dir,
        scratch_db_path=str(scratch), live_db_path=live_warehouse,
    )

    assert report.passed
    assert report.counts_ok and report.md5_ok
    assert scratch.exists()                                   # AC#1: built alongside
    assert (tmp_path / "warehouse.duckdb").read_bytes() == before  # AC#1: live untouched
    # md5 spot-check actually compared rows and found no drift.
    assert all(r.checked > 0 and r.mismatches == 0 for r in report.md5_results)


def test_validate_blocks_on_count_mismatch(silver_dir, live_warehouse, tmp_path):
    # A checkpoint claiming more CVEs than the migrated star has -> blocked (AC#2).
    processed = tmp_path / "bad_checkpoint"
    processed.mkdir()
    (processed / "checkpoint.json").write_text(json.dumps({
        "lastUpdatedAt": "x", "totalCVEs": 999, "totalCPEs": 3, "totalCVSS": 4,
    }), encoding="utf-8")
    scratch = tmp_path / "warehouse_scratch.duckdb"

    report = validate_migration(
        silver_dir=silver_dir, processed_dir=str(processed),
        scratch_db_path=str(scratch), live_db_path=live_warehouse,
    )
    assert not report.passed
    assert not report.counts_ok
    cve = next(r for r in report.count_results if r.measure == "CVE")
    assert cve.expected == 999 and cve.actual == 3 and not cve.ok


def test_validate_fails_closed_without_legacy_warehouse(silver_dir, processed_dir, tmp_path):
    # No legacy warehouse -> md5 spot-check proves nothing -> not passed (fail closed).
    scratch = tmp_path / "warehouse_scratch.duckdb"
    report = validate_migration(
        silver_dir=silver_dir, processed_dir=processed_dir,
        scratch_db_path=str(scratch), live_db_path=str(tmp_path / "absent.duckdb"),
    )
    assert report.counts_ok            # counts still reproduce
    assert not report.md5_ok           # but key parity was never verified
    assert not report.passed


def _build_live(tmp_path, name, cves, cpes, cvss):
    """Build a legacy warehouse from arbitrary store contents (for superset scenarios)."""
    d = tmp_path / f"proc_{name}"
    d.mkdir()
    (d / "cve_store.json").write_text(json.dumps(cves), encoding="utf-8")
    (d / "cpe_store.json").write_text(json.dumps(cpes), encoding="utf-8")
    (d / "cvss_store.json").write_text(json.dumps(cvss), encoding="utf-8")
    (d / "cpe_dictionary_store.json").write_text(json.dumps(_CPE_DICT), encoding="utf-8")
    path = tmp_path / f"live_{name}.duckdb"
    con = duckdb.connect(str(path))
    load_warehouse(con, str(d))
    con.close()
    return str(path)


def test_superset_mode_passes_when_migrated_is_fresher_superset(silver_dir, tmp_path):
    # Live warehouse + checkpoint reflect only the first 2 of the 3 silver CVEs (an older
    # snapshot). The migrated tier carries all 3 -> a fresher, non-lossy superset.
    subset_cves = _CVE[:2]
    subset_cpes = [c for c in _CPE if c["cve_id"] in {"CVE-2024-0001", "CVE-2024-0002"}]
    subset_cvss = [c for c in _CVSS if c["cve_id"] in {"CVE-2024-0001", "CVE-2024-0002"}]
    live = _build_live(tmp_path, "subset", subset_cves, subset_cpes, subset_cvss)

    processed = tmp_path / "proc_ckpt"
    processed.mkdir()
    (processed / "checkpoint.json").write_text(json.dumps({
        "lastUpdatedAt": "x", "totalCVEs": len(subset_cves),
        "totalCPEs": len(subset_cpes), "totalCVSS": len(subset_cvss),
    }), encoding="utf-8")

    report = validate_migration(
        silver_dir=silver_dir, processed_dir=str(processed),
        scratch_db_path=str(tmp_path / "scratch.duckdb"), live_db_path=live, mode="superset",
    )
    assert report.passed
    assert report.no_loss_ok and report.loss_count == 0
    assert all(r.delta >= 0 for r in report.count_results)
    assert "RESULT: PASS" in report.summary()


def test_superset_mode_blocks_on_data_loss(silver_dir, tmp_path):
    # Live warehouse contains a CVE that is NOT in the migrated tier -> loss -> blocked,
    # even though counts could otherwise look like a superset.
    extra = {"cve_id": "CVE-2099-9999", "descriptions": "ghost",
             "published": "2099-01-01T00:00:00", "vuln_status": "Analyzed",
             "source_identifier": "x", "references": [], "cwe": []}
    live = _build_live(tmp_path, "loss", _CVE + [extra], _CPE, _CVSS)
    processed = tmp_path / "ckpt_loss"
    processed.mkdir()
    (processed / "checkpoint.json").write_text(json.dumps({
        "lastUpdatedAt": "x", "totalCVEs": 1, "totalCPEs": 1, "totalCVSS": 1,
    }), encoding="utf-8")

    report = validate_migration(
        silver_dir=silver_dir, processed_dir=str(processed),
        scratch_db_path=str(tmp_path / "scratch.duckdb"), live_db_path=live, mode="superset",
    )
    assert report.loss_count == 1
    assert not report.no_loss_ok
    assert not report.passed


def test_summary_renders_pass_and_fail(silver_dir, processed_dir, live_warehouse, tmp_path):
    report = validate_migration(
        silver_dir=silver_dir, processed_dir=processed_dir,
        scratch_db_path=str(tmp_path / "scratch.duckdb"), live_db_path=live_warehouse,
    )
    text = report.summary()
    assert "RESULT: PASS" in text
    assert "Count parity" in text and "md5 key parity" in text
