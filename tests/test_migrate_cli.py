"""Tests for the migration harness CLI (``python -m src.migrate``) — issue 008."""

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
from src.migrate.__main__ import main
from src.migrate.cutover import LEGACY_STORE_FILES

from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT


@pytest.fixture
def env(tmp_path):
    """A consistent silver tier + legacy stores + checkpoint + live warehouse."""
    silver = tmp_path / "silver"
    records = transform_legacy_records(_CVE, _CPE, _CVSS)
    write_silver(records, silver_root=str(silver))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(silver))
    write_kev([], silver_root=str(silver))          # silver-only KEV catalog (issue 001)
    write_epss([], silver_root=str(silver))         # silver-only EPSS catalog (issue 002)
    write_cwe_catalog([], silver_root=str(silver))  # silver-only CWE catalog (issue 003)

    processed = tmp_path / "processed"
    processed.mkdir()
    (processed / "cve_store.json").write_text(json.dumps(_CVE), encoding="utf-8")
    (processed / "cpe_store.json").write_text(json.dumps(_CPE), encoding="utf-8")
    (processed / "cvss_store.json").write_text(json.dumps(_CVSS), encoding="utf-8")
    (processed / "cpe_dictionary_store.json").write_text(json.dumps(_CPE_DICT), encoding="utf-8")
    (processed / "checkpoint.json").write_text(json.dumps({
        "lastUpdatedAt": "2026-06-21T00:00:00+00:00",
        "totalCVEs": len(_CVE), "totalCPEs": len(_CPE), "totalCVSS": len(_CVSS),
    }), encoding="utf-8")

    live = tmp_path / "warehouse.duckdb"
    con = duckdb.connect(str(live))
    load_warehouse(con, str(processed))
    con.close()

    return {"silver": str(silver), "processed": str(processed), "live": str(live),
            "scratch": str(tmp_path / "scratch.duckdb"),
            "archive": str(tmp_path / "archive"), "tmp": tmp_path}


def _common(env):
    return ["--silver-dir", env["silver"], "--processed-dir", env["processed"],
            "--scratch-db", env["scratch"], "--live-db", env["live"]]


def test_validate_exits_zero_on_pass(env, capsys):
    rc = main(["validate", *_common(env)])
    assert rc == 0
    assert "RESULT: PASS" in capsys.readouterr().out


def test_validate_exits_nonzero_on_count_mismatch(env, capsys, tmp_path):
    # Corrupt the checkpoint so counts no longer reproduce.
    (tmp_path / "processed" / "checkpoint.json").write_text(json.dumps({
        "lastUpdatedAt": "x", "totalCVEs": 999, "totalCPEs": 3, "totalCVSS": 4,
    }), encoding="utf-8")
    rc = main(["validate", *_common(env)])
    assert rc == 1
    assert "RESULT: FAIL" in capsys.readouterr().out


def test_promote_without_confirm_is_a_dry_run(env, capsys):
    rc = main(["promote", *_common(env), "--archive-dir", env["archive"]])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Re-run with --confirm" in out
    # Live warehouse and stores untouched.
    assert (env["tmp"] / "warehouse.duckdb").exists()
    assert (env["tmp"] / "processed" / "cve_store.json").exists()


def test_promote_with_confirm_cuts_over(env, capsys):
    rc = main(["promote", *_common(env), "--archive-dir", env["archive"], "--confirm"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Cutover complete" in out
    # Stores archived (retained), gone from processed; scratch consumed into live.
    for name in LEGACY_STORE_FILES:
        assert not (env["tmp"] / "processed" / name).exists()
    assert not (env["tmp"] / "scratch.duckdb").exists()
    # Live warehouse is now queryable (the migrated build).
    con = duckdb.connect(env["live"], read_only=True)
    try:
        assert con.execute("SELECT count(*) FROM cve_fact").fetchone()[0] == 3
    finally:
        con.close()


def test_promote_blocked_does_not_cut_over(env, capsys, tmp_path):
    (tmp_path / "processed" / "checkpoint.json").write_text(json.dumps({
        "lastUpdatedAt": "x", "totalCVEs": 999, "totalCPEs": 3, "totalCVSS": 4,
    }), encoding="utf-8")
    rc = main(["promote", *_common(env), "--archive-dir", env["archive"], "--confirm"])
    assert rc == 1
    assert "cutover blocked" in capsys.readouterr().out.lower()
    assert (env["tmp"] / "processed" / "cve_store.json").exists()  # nothing archived
