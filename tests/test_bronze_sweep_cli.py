"""Tests for the bronze sweep operational entrypoint (issue 004 launcher).

Issue 004 is "an operational run of the resumable sweep, not new code" — but there
was no way to *launch* it: no `python -m src.bronze`, no place to configure logging,
inject a runs ledger, pass `since`, or print a clean resume hint when the breaker
trips. This module is that missing glue. Collaborators (the sweep, the ledger) are
injected, so every test is network-free and asserts wiring, not NVD behaviour.
"""

import json
import os
from datetime import datetime, timezone

import pytest

from src.bronze import run_bronze_sweep as cli
from src.bronze.sweep import CircuitOpen
from src.ledger.runs_ledger import RunsLedger


def _ledger_factory(tmp_path):
    return lambda: RunsLedger(db_path=str(tmp_path / "runs_ledger.duckdb"))


class _RecordingSweep:
    """Stands in for ``run_sweep``; records how the CLI invoked it."""

    def __init__(self, raises=None):
        self.calls = []
        self._raises = raises

    def __call__(self, feed, start, end=None, *, ledger=None, **kwargs):
        self.calls.append({"feed": feed, "start": start, "end": end,
                           "ledger": ledger, "kwargs": kwargs})
        if self._raises is not None:
            raise self._raises


# --- argument parsing -------------------------------------------------------------

def test_parse_since_attaches_utc_to_a_naive_date():
    dt = cli._parse_dt("2024-12-01")
    assert dt == datetime(2024, 12, 1, tzinfo=timezone.utc)
    assert dt.tzinfo is not None


def test_parser_defaults_feed_to_modified():
    args = cli.build_parser().parse_args(["--since", "2024-12-01"])
    assert args.feed == "modified"
    assert args.until is None


# --- sweep command wiring ---------------------------------------------------------

def test_sweep_command_runs_sweep_with_window_feed_and_injected_ledger(tmp_path):
    sweep = _RecordingSweep()
    args = cli.build_parser().parse_args(
        ["--since", "2024-12-01", "--until", "2025-01-01", "--feed", "modified",
         "--bronze-root", str(tmp_path / "bronze")]
    )
    rc = cli.sweep_command(args, sweep=sweep, ledger_factory=_ledger_factory(tmp_path))

    assert rc == 0
    assert len(sweep.calls) == 1
    call = sweep.calls[0]
    assert call["feed"] == "modified"
    assert call["start"] == datetime(2024, 12, 1, tzinfo=timezone.utc)
    assert call["end"] == datetime(2025, 1, 1, tzinfo=timezone.utc)
    assert isinstance(call["ledger"], RunsLedger)  # a real ledger is injected
    assert call["kwargs"]["bronze_root"] == str(tmp_path / "bronze")


def test_sweep_command_passes_end_none_when_until_omitted(tmp_path):
    sweep = _RecordingSweep()
    args = cli.build_parser().parse_args(["--since", "2024-12-01"])
    cli.sweep_command(args, sweep=sweep, ledger_factory=_ledger_factory(tmp_path))
    # run_sweep pins "now" itself when end is None; the CLI must not re-read the clock.
    assert sweep.calls[0]["end"] is None


def test_sweep_command_on_circuit_open_returns_nonzero_and_hints_resume(tmp_path, capsys):
    sweep = _RecordingSweep(raises=CircuitOpen("NVD down at index 42"))
    args = cli.build_parser().parse_args(
        ["--since", "2024-12-01", "--bronze-root", str(tmp_path / "bronze")]
    )
    rc = cli.sweep_command(args, sweep=sweep, ledger_factory=_ledger_factory(tmp_path))

    assert rc != 0  # a tripped breaker is a non-zero, resumable exit
    out = capsys.readouterr().out.lower()
    assert "resume" in out  # tells the operator how to continue
    assert "re-run" in out or "rerun" in out or "same command" in out


# --- status command ---------------------------------------------------------------

def test_status_command_reports_cursor_position_and_last_run(tmp_path, capsys):
    bronze_root = tmp_path / "bronze"
    bronze_root.mkdir()
    # a durable cursor mid-sweep
    cursor = {
        "feed": "modified",
        "window_start": "2024-12-01T00:00:00+00:00",
        "window_end": "2025-01-01T00:00:00+00:00",
        "chunk_start": "2024-12-01T00:00:00+00:00",
        "chunk_end": "2025-01-01T00:00:00+00:00",
        "page_index": 6000,
    }
    (bronze_root / "sweep_modified.cursor.json").write_text(json.dumps(cursor))

    led = RunsLedger(db_path=str(tmp_path / "runs_ledger.duckdb"))
    led.record(stage="bronze_sweep", feed="modified",
               window_start=datetime(2024, 12, 1, tzinfo=timezone.utc),
               window_end=datetime(2025, 1, 1, tzinfo=timezone.utc),
               pages=3, rows_in=6000, rows_written=6000, status="failed",
               error="NVD down at index 6000",
               started_at=datetime(2026, 6, 1, tzinfo=timezone.utc),
               ended_at=datetime(2026, 6, 1, 0, 30, tzinfo=timezone.utc))

    args = cli.build_parser().parse_args(
        ["--status", "--feed", "modified", "--bronze-root", str(bronze_root)]
    )
    rc = cli.status_command(args, ledger_factory=lambda: led)

    assert rc == 0
    out = capsys.readouterr().out
    assert "6000" in out          # cursor page_index is shown
    assert "failed" in out        # last ledger run status is shown


def test_status_command_with_no_cursor_reports_idle(tmp_path, capsys):
    bronze_root = tmp_path / "bronze"
    bronze_root.mkdir()
    led = RunsLedger(db_path=str(tmp_path / "runs_ledger.duckdb"))

    args = cli.build_parser().parse_args(
        ["--status", "--feed", "modified", "--bronze-root", str(bronze_root)]
    )
    rc = cli.status_command(args, ledger_factory=lambda: led)

    assert rc == 0
    out = capsys.readouterr().out.lower()
    assert "no" in out and ("cursor" in out or "active sweep" in out)


# --- main dispatch ----------------------------------------------------------------

def test_main_dispatches_to_status(tmp_path):
    bronze_root = tmp_path / "bronze"
    bronze_root.mkdir()
    calls = {"status": 0, "sweep": 0}

    def fake_status(args, **kw):
        calls["status"] += 1
        return 0

    def fake_sweep_cmd(args, **kw):
        calls["sweep"] += 1
        return 0

    rc = cli.main(
        ["--status", "--feed", "modified", "--bronze-root", str(bronze_root)],
        status_command=fake_status, sweep_command=fake_sweep_cmd,
    )
    assert rc == 0
    assert calls == {"status": 1, "sweep": 0}


def test_main_requires_since_for_a_sweep(capsys):
    # Without --since (and not --status) the launcher refuses rather than sweeping.
    rc = cli.main([], status_command=lambda *a, **k: 0,
                  sweep_command=lambda *a, **k: 0)
    assert rc != 0
