"""The bronze sweep records each run to the runs ledger (issue 003).

These bind the sweep (issue 002) to the ledger (issue 003): a completed sweep writes
exactly one success row carrying its window/pages/rows, and a sweep cut short by a
persistent NVD outage writes exactly one failed row whose window agrees with the
durable cursor it left behind — so recovery is informed and history and cursor agree.
Collaborators are injected (fake NVD iterator, no-op sleep, tmp ledger db); no network.
"""

import json
import os
from datetime import datetime, timezone

import pytest

from src.bronze.sweep import run_sweep, CircuitOpen
from src.ledger.runs_ledger import RunsLedger

D0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
D_END = datetime(2026, 2, 1, tzinfo=timezone.utc)  # 31 days -> a single chunk
_NOOP = lambda *a, **k: None


def _raw_entry(i):
    return {"cve": {"id": f"CVE-2026-{i:04d}", "lastModified": f"2026-06-{i + 1:02d}T00:00:00.000",
                    "published": "2024-01-01T00:00:00.000"}}


def _make_factory(num_pages, *, fail_at=None, fail_times=0):
    state = {"fails_remaining": fail_times}

    def factory(start, end, start_index):
        for i in range(start_index, num_pages):
            if i == fail_at and state["fails_remaining"] > 0:
                state["fails_remaining"] -= 1
                raise RuntimeError(f"NVD 503 storm at page {i}")
            yield [_raw_entry(i)], i + 1, num_pages

    return factory


def _ledger(tmp_path):
    return RunsLedger(db_path=str(tmp_path / "runs_ledger.duckdb"))


def test_completed_sweep_writes_one_success_row(tmp_path):
    led = _ledger(tmp_path)
    run_sweep("modified", D0, D_END, bronze_root=str(tmp_path / "bronze"),
              iter_factory=_make_factory(3), sleep=_NOOP, ledger=led)

    rows = led.all_runs()
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "success"
    assert row["stage"] == "bronze_sweep"
    assert row["feed"] == "modified"
    assert row["pages"] == 3
    assert row["rows_in"] == 3
    assert row["rows_written"] == 3
    assert row["error"] is None


def test_breaker_tripped_sweep_writes_one_failed_row_agreeing_with_cursor(tmp_path):
    led = _ledger(tmp_path)
    cursor = str(tmp_path / "c.json")
    # page 1 fails persistently -> breaker trips after page 0 lands.
    factory = _make_factory(4, fail_at=1, fail_times=99)

    with pytest.raises(CircuitOpen):
        run_sweep("modified", D0, D_END, bronze_root=str(tmp_path / "bronze"),
                  cursor_path=cursor, iter_factory=factory, page_batch=1,
                  breaker_threshold=3, sleep=_NOOP, ledger=led)

    rows = led.all_runs()
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "failed"
    assert row["error"]  # carries resume context (the persistent-outage message)
    assert row["pages"] == 1  # page 0 landed before the breaker tripped

    # the recorded window agrees with the durable cursor left for resume
    cur = json.load(open(cursor))
    assert row["window_start"] == datetime.fromisoformat(cur["window_start"]).replace(tzinfo=None)
    assert row["window_end"] == datetime.fromisoformat(cur["window_end"]).replace(tzinfo=None)


def test_sweep_without_ledger_is_unaffected(tmp_path):
    # The ledger is optional; omitting it leaves the sweep's behaviour unchanged.
    run_sweep("modified", D0, D_END, bronze_root=str(tmp_path / "bronze"),
              iter_factory=_make_factory(2), sleep=_NOOP)
    assert os.path.isdir(str(tmp_path / "bronze"))
