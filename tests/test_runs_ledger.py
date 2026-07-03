"""Tests for the append-only runs ledger (issue 003).

The ledger is a DuckDB table that records one row per stage run. Every test points
it at a throwaway ``tmp_path`` database, so the suite is fully network-free and never
touches the real ledger: we assert append-only semantics, exactly-one-row-per-run on
both success and failure, captured timing/error context, and the freshness and
coverage queries the observability stories ask for.
"""

from datetime import datetime, timezone

import pytest

from src.ledger.runs_ledger import RunsLedger


W0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
W1 = datetime(2026, 4, 1, tzinfo=timezone.utc)


def _ledger(tmp_path):
    return RunsLedger(db_path=str(tmp_path / "runs_ledger.duckdb"))


# --- append-only record + freshness -----------------------------------------------

def test_record_appends_a_row_and_last_run_reports_freshness(tmp_path):
    led = _ledger(tmp_path)
    led.record(
        stage="bronze_sweep", feed="modified", window_start=W0, window_end=W1,
        pages=3, rows_in=300, rows_written=298, status="success",
        started_at=datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc),
        ended_at=datetime(2026, 6, 1, 10, 5, tzinfo=timezone.utc),
    )

    last = led.last_run(stage="bronze_sweep")
    assert last["status"] == "success"
    assert last["pages"] == 3
    assert last["rows_in"] == 300
    assert last["rows_written"] == 298
    assert last["feed"] == "modified"


def test_records_are_append_only_never_mutated(tmp_path):
    led = _ledger(tmp_path)
    for i in range(3):
        led.record(
            stage="bronze_sweep", feed="modified", window_start=W0, window_end=W1,
            pages=i, rows_in=i, rows_written=i, status="success",
            started_at=datetime(2026, 6, 1, 10, i, tzinfo=timezone.utc),
            ended_at=datetime(2026, 6, 1, 10, i + 1, tzinfo=timezone.utc),
        )
    assert len(led.all_runs()) == 3
    # freshness returns the most recently ended run, not the first
    assert led.last_run(stage="bronze_sweep")["pages"] == 2


def test_last_run_filters_by_stage_and_feed(tmp_path):
    led = _ledger(tmp_path)
    led.record(stage="bronze_sweep", feed="published", window_start=W0, window_end=W1,
               pages=1, rows_in=1, rows_written=1, status="success",
               started_at=datetime(2026, 6, 1, tzinfo=timezone.utc),
               ended_at=datetime(2026, 6, 1, 0, 1, tzinfo=timezone.utc))
    led.record(stage="dictionary_harvest", feed=None, window_start=None, window_end=None,
               pages=0, rows_in=10, rows_written=10, status="success",
               started_at=datetime(2026, 6, 2, tzinfo=timezone.utc),
               ended_at=datetime(2026, 6, 2, 0, 1, tzinfo=timezone.utc))

    assert led.last_run()["stage"] == "dictionary_harvest"  # newest overall
    assert led.last_run(stage="bronze_sweep")["feed"] == "published"
    assert led.last_run(feed="published")["stage"] == "bronze_sweep"
    assert led.last_run(stage="bronze_sweep", feed="modified") is None


# --- context-manager run: exactly one row on success and failure ------------------

def test_run_context_records_one_success_row_with_timing(tmp_path):
    led = _ledger(tmp_path)
    with led.run(stage="bronze_sweep", feed="modified",
                 window_start=W0, window_end=W1) as handle:
        handle.pages = 2
        handle.rows_in = 200
        handle.rows_written = 200

    rows = led.all_runs()
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "success"
    assert row["error"] is None
    assert row["pages"] == 2
    assert row["rows_written"] == 200
    assert row["ended_at"] >= row["started_at"]


def test_run_context_records_one_failed_row_and_reraises(tmp_path):
    led = _ledger(tmp_path)

    class Boom(RuntimeError):
        pass

    with pytest.raises(Boom):
        with led.run(stage="bronze_sweep", feed="modified",
                     window_start=W0, window_end=W1) as handle:
            handle.pages = 1
            handle.rows_written = 100
            raise Boom("NVD persistently unavailable at index 7")

    rows = led.all_runs()
    assert len(rows) == 1  # the failure still produced exactly one row
    row = rows[0]
    assert row["status"] == "failed"
    assert "index 7" in row["error"]
    # partial progress is preserved as resume context
    assert row["pages"] == 1
    assert row["rows_written"] == 100


# --- coverage over time -----------------------------------------------------------

def test_coverage_over_time_aggregates_rows_written_by_day(tmp_path):
    led = _ledger(tmp_path)
    # two runs on day one, one on day two
    led.record(stage="bronze_sweep", feed="modified", window_start=W0, window_end=W1,
               pages=1, rows_in=50, rows_written=50, status="success",
               started_at=datetime(2026, 6, 1, 9, tzinfo=timezone.utc),
               ended_at=datetime(2026, 6, 1, 9, 5, tzinfo=timezone.utc))
    led.record(stage="bronze_sweep", feed="modified", window_start=W0, window_end=W1,
               pages=1, rows_in=30, rows_written=30, status="success",
               started_at=datetime(2026, 6, 1, 11, tzinfo=timezone.utc),
               ended_at=datetime(2026, 6, 1, 11, 5, tzinfo=timezone.utc))
    led.record(stage="bronze_sweep", feed="modified", window_start=W0, window_end=W1,
               pages=1, rows_in=20, rows_written=20, status="success",
               started_at=datetime(2026, 6, 2, 9, tzinfo=timezone.utc),
               ended_at=datetime(2026, 6, 2, 9, 5, tzinfo=timezone.utc))

    cov = led.coverage_over_time(stage="bronze_sweep")
    by_day = {row["day"]: row for row in cov}
    assert by_day[datetime(2026, 6, 1).date()]["rows_written"] == 80
    assert by_day[datetime(2026, 6, 1).date()]["runs"] == 2
    assert by_day[datetime(2026, 6, 2).date()]["rows_written"] == 20


# --- transient lock retry ----------------------------------------------------------

def test_connect_retries_through_a_transient_lock(tmp_path, monkeypatch):
    # Concurrent jobs (cycle + bulk dictionary + refreshes) each open the ledger for
    # milliseconds; DuckDB's exclusive file lock makes a collision an IOException.
    # _connect must ride through a transient lock instead of crashing the job.
    import duckdb as _duckdb

    led = _ledger(tmp_path)
    real_connect = _duckdb.connect
    failures = {"left": 2}

    def flaky_connect(path, *a, **kw):
        if failures["left"] > 0:
            failures["left"] -= 1
            raise _duckdb.IOException(
                "IO Error: Cannot open file: being used by another process")
        return real_connect(path, *a, **kw)

    monkeypatch.setattr("src.ledger.runs_ledger.duckdb.connect", flaky_connect)
    monkeypatch.setattr(RunsLedger, "_LOCK_RETRY_INTERVAL", 0.01)
    led.record(stage="bronze_sweep", status="success",
               started_at=W0, ended_at=W1)  # would previously raise
    assert failures["left"] == 0
    assert led.last_run(stage="bronze_sweep")["status"] == "success"


def test_connect_gives_up_after_the_retry_deadline(tmp_path, monkeypatch):
    import duckdb as _duckdb

    led = _ledger(tmp_path)

    def always_locked(path, *a, **kw):
        raise _duckdb.IOException(
            "IO Error: Cannot open file: being used by another process")

    monkeypatch.setattr("src.ledger.runs_ledger.duckdb.connect", always_locked)
    monkeypatch.setattr(RunsLedger, "_LOCK_RETRY_SECS", 0.05)
    monkeypatch.setattr(RunsLedger, "_LOCK_RETRY_INTERVAL", 0.01)
    with pytest.raises(_duckdb.IOException):
        led.record(stage="bronze_sweep", status="success",
                   started_at=W0, ended_at=W1)
