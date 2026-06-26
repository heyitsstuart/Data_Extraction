"""Tests for the steady-state medallion orchestrator (issue 009).

A normal incremental run is the medallion flow — bronze → silver → gold, in sequence,
each stage recorded to the runs ledger, with ``last_run`` advancing only after gold is
rebuilt. These tests inject fakes for the three stages (no network, no DuckDB) and assert
the sequencing, the shared ledger, the bounded silver ``since`` window, the live-warehouse
gold target, the high-water-mark advance, and the resumable exit on a tripped breaker.
"""

from datetime import datetime, timezone

import pytest

import src.pipeline.run_pipeline as rp
from src.bronze.sweep import CircuitOpen
from src.ledger.runs_ledger import RunsLedger
from src.load.run_load import DEFAULT_DB_PATH
from src.pipeline.steady_state import GOLD_STAGE, main, run_steady_state


@pytest.fixture
def last_run(tmp_path, monkeypatch):
    path = tmp_path / "last_run.txt"
    path.write_text("2026-06-01T00:00:00+00:00")
    monkeypatch.setattr(rp, "LAST_RUN_FILE", str(path))
    return path


def _fakes():
    calls = []

    def sweep(feed, start, end, *, bronze_root, ledger):
        calls.append(("sweep", feed, ledger))

    def build_silver(*, bronze_root, silver_root, ledger, since):
        calls.append(("silver", since, ledger))
        return {"rows_out": 7}

    def build_gold(*, silver_dir, db_path):
        calls.append(("gold", db_path))
        return {"cve_fact": 42}

    return calls, sweep, build_silver, build_gold


def test_runs_bronze_silver_gold_in_sequence(last_run, tmp_path):
    calls, sweep, build_silver, build_gold = _fakes()
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    end = datetime(2026, 6, 26, tzinfo=timezone.utc)

    summary = run_steady_state(ledger=ledger, now=end, sweep=sweep,
                               build_silver=build_silver, build_gold=build_gold)

    # published then modified swept, then silver, then gold — in that order.
    order = [c[0] for c in calls]
    assert order == ["sweep", "sweep", "silver", "gold"]
    assert [c[1] for c in calls if c[0] == "sweep"] == ["published", "modified"]
    assert summary["gold"]["cve_fact"] == 42


def test_silver_window_is_bounded_to_since_last_run(last_run, tmp_path):
    calls, sweep, build_silver, build_gold = _fakes()
    run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                     now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold)
    since = next(c[1] for c in calls if c[0] == "silver")
    assert since == datetime(2026, 6, 1, tzinfo=timezone.utc).date()


def test_gold_targets_live_warehouse(last_run, tmp_path):
    calls, sweep, build_silver, build_gold = _fakes()
    run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                     now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold)
    gold_target = next(c[1] for c in calls if c[0] == "gold")
    assert gold_target == DEFAULT_DB_PATH


def test_same_ledger_passed_to_each_stage_and_gold_recorded(last_run, tmp_path):
    calls, sweep, build_silver, build_gold = _fakes()
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    run_steady_state(ledger=ledger, now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold)

    # The orchestrator threads the one ledger through every stage that records itself.
    stage_ledgers = [c[-1] for c in calls if c[0] in ("sweep", "silver")]
    assert all(l is ledger for l in stage_ledgers)
    # And it records the gold rebuild itself (the other stages record their own rows).
    gold_runs = [r for r in ledger.all_runs() if r["stage"] == GOLD_STAGE]
    assert len(gold_runs) == 1
    assert gold_runs[0]["status"] == "success"
    assert gold_runs[0]["rows_written"] == 42


def test_last_run_advances_only_after_gold(last_run, tmp_path):
    calls, sweep, build_silver, build_gold = _fakes()
    end = datetime(2026, 6, 26, tzinfo=timezone.utc)
    run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")), now=end,
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold)
    assert last_run.read_text().strip() == end.isoformat()


def test_abort_mid_cycle_does_not_advance_last_run(last_run, tmp_path):
    calls, _, build_silver, build_gold = _fakes()

    def failing_sweep(feed, start, end, *, bronze_root, ledger):
        raise CircuitOpen("NVD down")

    with pytest.raises(CircuitOpen):
        run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                         now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                         sweep=failing_sweep, build_silver=build_silver, build_gold=build_gold)
    # high-water mark untouched — re-run resumes the same window.
    assert last_run.read_text().strip() == "2026-06-01T00:00:00+00:00"


def test_cli_resumable_exit_on_breaker(last_run, tmp_path):
    def run(**kwargs):
        raise CircuitOpen("NVD persistently down")

    code = main([], run=run, ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 2


def test_cli_ok_exit_on_success(last_run, tmp_path):
    calls, sweep, build_silver, build_gold = _fakes()

    def run(**kwargs):
        return run_steady_state(now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                                sweep=sweep, build_silver=build_silver,
                                build_gold=build_gold, **kwargs)

    code = main([], run=run, ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 0
