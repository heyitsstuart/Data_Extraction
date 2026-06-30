"""Tests for the standalone EPSS refresh orchestrator (issue 002).

End-to-end with an injected fake fetcher, a temp silver root, and a seeded silver ``cve``
dataset: assert the fetched scores are filtered to known CVEs, full-snapshot replace /
idempotency, and that a runs-ledger row is recorded with fetched vs written counts. No
network.
"""

import duckdb
import pytest

from src.ledger.runs_ledger import RunsLedger
from src.silver.epss import epss_path
from src.silver.refresh_epss import LEDGER_STAGE, main, refresh_epss
from src.silver.transform import SilverRecords
from src.silver.writer import write_silver


def _seed_cve(silver_root, cve_ids, month="2024-01"):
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


def _fetcher(*scores):
    return lambda: list(scores)


def test_refresh_writes_filtered_scores_to_silver(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001", "CVE-2024-0002"])
    summary = refresh_epss(silver_root=str(tmp_path), fetcher=_fetcher(
        _score("CVE-2024-0001"), _score("CVE-2099-9999"), _score("CVE-2024-0002")))
    assert summary == {"fetched": 3, "written": 2}  # the unknown CVE is filtered out
    assert {r["cve_id"] for r in _read(tmp_path)} == {"CVE-2024-0001", "CVE-2024-0002"}


def test_refresh_is_idempotent(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    fetch = _fetcher(_score("CVE-2024-0001"))
    refresh_epss(silver_root=str(tmp_path), fetcher=fetch)
    first = _read(tmp_path)
    refresh_epss(silver_root=str(tmp_path), fetcher=fetch)  # re-run, same snapshot
    assert _read(tmp_path) == first


def test_refresh_full_snapshot_replaces_prior(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    refresh_epss(silver_root=str(tmp_path),
                 fetcher=_fetcher(_score("CVE-2024-0001", epss=0.10)))
    refresh_epss(silver_root=str(tmp_path),
                 fetcher=_fetcher(_score("CVE-2024-0001", epss=0.90)))  # newer snapshot
    rows = _read(tmp_path)
    assert len(rows) == 1
    assert rows[0]["epss_score"] == 0.90


def test_refresh_records_one_ledger_row_with_fetched_and_written(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    refresh_epss(silver_root=str(tmp_path), ledger=ledger,
                 fetcher=_fetcher(_score("CVE-2024-0001"), _score("CVE-2099-9999")))

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["rows_in"] == 2     # fetched
    assert runs[0]["rows_written"] == 1  # kept after the known-CVE filter


def test_failed_fetch_records_failed_ledger_row(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def boom():
        raise RuntimeError("feed down")

    with pytest.raises(RuntimeError):
        refresh_epss(silver_root=str(tmp_path), ledger=ledger, fetcher=boom)

    runs = [r for r in ledger.all_runs() if r["stage"] == LEDGER_STAGE]
    assert len(runs) == 1
    assert runs[0]["status"] == "failed"
    assert runs[0]["error"]


def test_cli_runs_end_to_end(tmp_path):
    _seed_cve(tmp_path, ["CVE-2024-0001"])
    code = main(
        ["--silver-root", str(tmp_path)],
        refresh=lambda **kw: refresh_epss(fetcher=_fetcher(_score("CVE-2024-0001")), **kw),
        ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")),
    )
    assert code == 0
    assert {r["cve_id"] for r in _read(tmp_path)} == {"CVE-2024-0001"}
