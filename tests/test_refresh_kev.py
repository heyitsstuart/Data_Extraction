"""Tests for the standalone KEV refresh orchestrator (issue 001).

End-to-end with an injected fake fetcher and a temp silver root: assert full-snapshot
replace / idempotency (re-running yields the same dataset), that a later snapshot fully
replaces the prior one, and that a runs-ledger row is recorded. No network.
"""

import duckdb

from src.ledger.runs_ledger import RunsLedger
from src.silver.kev import kev_path
from src.silver.refresh_kev import LEDGER_STAGE, main, refresh_kev


def _entry(cve_id, **overrides):
    base = {
        "cve_id": cve_id,
        "vendor_project": "Acme",
        "product": "Widget",
        "vulnerability_name": f"{cve_id} flaw",
        "date_added": "2024-01-01",
        "short_description": "desc",
        "required_action": "patch",
        "due_date": "2024-01-15",
        "known_ransomware_use": False,
    }
    base.update(overrides)
    return base


def _read(silver_root):
    con = duckdb.connect()
    try:
        cur = con.execute("SELECT * FROM read_parquet(?)",
                          [kev_path(silver_root).replace("\\", "/")])
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def _fetcher(*entries):
    return lambda: list(entries)


def test_refresh_writes_fetched_catalog_to_silver(tmp_path):
    summary = refresh_kev(silver_root=str(tmp_path),
                          fetcher=_fetcher(_entry("CVE-2024-0001"), _entry("CVE-2024-0002")))
    assert summary == {"fetched": 2, "written": 2}
    assert {r["cve_id"] for r in _read(str(tmp_path))} == {"CVE-2024-0001", "CVE-2024-0002"}


def test_refresh_is_idempotent(tmp_path):
    fetch = _fetcher(_entry("CVE-2024-0001"), _entry("CVE-2024-0002"))
    refresh_kev(silver_root=str(tmp_path), fetcher=fetch)
    first = _read(str(tmp_path))
    refresh_kev(silver_root=str(tmp_path), fetcher=fetch)  # re-run, same snapshot
    second = _read(str(tmp_path))
    assert first == second


def test_refresh_full_snapshot_replaces_prior(tmp_path):
    refresh_kev(silver_root=str(tmp_path), fetcher=_fetcher(_entry("CVE-2024-0001")))
    # A later snapshot drops 0001 and adds 0002 -> only the new snapshot remains.
    refresh_kev(silver_root=str(tmp_path), fetcher=_fetcher(_entry("CVE-2024-0002")))
    assert {r["cve_id"] for r in _read(str(tmp_path))} == {"CVE-2024-0002"}


def test_refresh_records_one_ledger_row(tmp_path):
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    refresh_kev(silver_root=str(tmp_path), ledger=ledger,
                fetcher=_fetcher(_entry("CVE-2024-0001"), _entry("CVE-2024-0002")))

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_in"] == 2
    assert runs[0]["rows_written"] == 2


def test_failed_fetch_records_failed_ledger_row(tmp_path):
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def boom():
        raise RuntimeError("feed down")

    import pytest
    with pytest.raises(RuntimeError):
        refresh_kev(silver_root=str(tmp_path), ledger=ledger, fetcher=boom)

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "failed"
    assert runs[0]["error"]


def test_cli_runs_end_to_end(tmp_path):
    code = main(
        ["--silver-root", str(tmp_path)],
        refresh=lambda **kw: refresh_kev(fetcher=_fetcher(_entry("CVE-2024-0001")), **kw),
        ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")),
    )
    assert code == 0
    assert {r["cve_id"] for r in _read(str(tmp_path))} == {"CVE-2024-0001"}
