"""Tests for the standalone MITRE CWE catalog refresh orchestrator (issue 003).

End-to-end with an injected fake fetcher and a temp silver root: assert full-snapshot
replace / idempotency, that a later catalog fully replaces the prior one, and that a
runs-ledger row is recorded. No network.
"""

import duckdb
import pytest

from src.ledger.runs_ledger import RunsLedger
from src.silver.cwe_catalog import cwe_catalog_path
from src.silver.refresh_cwe import LEDGER_STAGE, main, refresh_cwe


def _entry(cwe_id, **overrides):
    base = {"cwe_id": cwe_id, "name": f"{cwe_id} weakness",
            "abstraction": "Base", "description": "desc"}
    base.update(overrides)
    return base


def _read(silver_root):
    con = duckdb.connect()
    try:
        cur = con.execute("SELECT * FROM read_parquet(?)",
                          [cwe_catalog_path(silver_root).replace("\\", "/")])
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def _fetcher(*entries):
    return lambda: list(entries)


def test_refresh_writes_fetched_catalog_to_silver(tmp_path):
    summary = refresh_cwe(silver_root=str(tmp_path),
                          fetcher=_fetcher(_entry("CWE-79"), _entry("CWE-89")))
    assert summary == {"fetched": 2, "written": 2}
    assert {r["cwe_id"] for r in _read(str(tmp_path))} == {"CWE-79", "CWE-89"}


def test_refresh_is_idempotent(tmp_path):
    fetch = _fetcher(_entry("CWE-79"), _entry("CWE-89"))
    refresh_cwe(silver_root=str(tmp_path), fetcher=fetch)
    first = _read(str(tmp_path))
    refresh_cwe(silver_root=str(tmp_path), fetcher=fetch)  # re-run, same catalog
    assert _read(str(tmp_path)) == first


def test_refresh_full_snapshot_replaces_prior(tmp_path):
    refresh_cwe(silver_root=str(tmp_path), fetcher=_fetcher(_entry("CWE-79")))
    refresh_cwe(silver_root=str(tmp_path), fetcher=_fetcher(_entry("CWE-89")))  # new catalog
    assert {r["cwe_id"] for r in _read(str(tmp_path))} == {"CWE-89"}


def test_refresh_records_one_ledger_row(tmp_path):
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    refresh_cwe(silver_root=str(tmp_path), ledger=ledger,
                fetcher=_fetcher(_entry("CWE-79"), _entry("CWE-89")))

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_in"] == 2
    assert runs[0]["rows_written"] == 2


def test_failed_fetch_records_failed_ledger_row(tmp_path):
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def boom():
        raise RuntimeError("feed down")

    with pytest.raises(RuntimeError):
        refresh_cwe(silver_root=str(tmp_path), ledger=ledger, fetcher=boom)

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "failed"
    assert runs[0]["error"]


def test_cli_runs_end_to_end(tmp_path):
    code = main(
        ["--silver-root", str(tmp_path)],
        refresh=lambda **kw: refresh_cwe(fetcher=_fetcher(_entry("CWE-79")), **kw),
        ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")),
    )
    assert code == 0
    assert {r["cwe_id"] for r in _read(str(tmp_path))} == {"CWE-79"}
