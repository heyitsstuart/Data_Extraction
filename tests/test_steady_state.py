"""Tests for the steady-state medallion orchestrator (issues 009, 129).

A normal incremental run is the medallion flow — bronze → silver → gold → publish, in
sequence, each stage recorded to the runs ledger, with ``last_run`` advancing only after
gold is rebuilt. Most tests inject fakes for the stages (no network, no DuckDB) and
assert the sequencing, the shared ledger, the bounded silver ``since`` window, the
live-warehouse gold target, the high-water-mark advance, the resumable exit on a tripped
breaker, and the publish stage's failure isolation (a failed publish leaves the prior
snapshot served and never blocks the next cycle from retrying). The two
``test_cycle_records_publish_ledger_row*`` tests run the real gold load + publish over
tiny fixtures to prove the ledger rows land end to end.
"""

from datetime import datetime, timezone

import pytest

import src.pipeline.run_pipeline as rp
from src.bronze.sweep import CircuitOpen
from src.ledger.runs_ledger import RunsLedger
from src.ledger.stage_lock import StageAlreadyRunning, StageLock
from src.load.run_load import DEFAULT_DB_PATH
from src.pipeline.steady_state import GOLD_STAGE, LOCK_STAGE, main, run_steady_state


class _NoLock:
    """A no-op stand-in for StageLock so CLI tests never touch the real data/locks/."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _BusyLock:
    """A lock whose acquire always reports another live holder (exit-3 path)."""

    def __enter__(self):
        raise StageAlreadyRunning(LOCK_STAGE, {"pid": 999, "host": "other", "started_at": "now"})

    def __exit__(self, *exc):
        return False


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

    def publish(*, db_path, ledger):
        calls.append(("publish", db_path, ledger))
        return {"snapshot_id": "20260626T000000Z-run00001", "mart_count": 11,
                "total_rows": 99}

    return calls, sweep, build_silver, build_gold, publish


def test_runs_bronze_silver_gold_publish_in_sequence(last_run, tmp_path):
    calls, sweep, build_silver, build_gold, publish = _fakes()
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    end = datetime(2026, 6, 26, tzinfo=timezone.utc)

    summary = run_steady_state(ledger=ledger, now=end, sweep=sweep,
                               build_silver=build_silver, build_gold=build_gold,
                               publish=publish)

    # published then modified swept, then silver, then gold, then publish — in that order.
    order = [c[0] for c in calls]
    assert order == ["sweep", "sweep", "silver", "gold", "publish"]
    assert [c[1] for c in calls if c[0] == "sweep"] == ["published", "modified"]
    assert summary["gold"]["cve_fact"] == 42
    assert summary["publish"]["snapshot_id"] == "20260626T000000Z-run00001"
    assert summary["publish_error"] is None


def test_silver_window_is_bounded_to_since_last_run(last_run, tmp_path):
    calls, sweep, build_silver, build_gold, publish = _fakes()
    run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                     now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold,
                     publish=publish)
    since = next(c[1] for c in calls if c[0] == "silver")
    assert since == datetime(2026, 6, 1, tzinfo=timezone.utc).date()


def test_gold_targets_live_warehouse(last_run, tmp_path):
    calls, sweep, build_silver, build_gold, publish = _fakes()
    run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                     now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold,
                     publish=publish)
    gold_target = next(c[1] for c in calls if c[0] == "gold")
    assert gold_target == DEFAULT_DB_PATH


def test_publish_exports_the_live_warehouse_under_the_shared_ledger(last_run, tmp_path):
    calls, sweep, build_silver, build_gold, publish = _fakes()
    ledger = RunsLedger(db_path=str(tmp_path / "l.duckdb"))
    run_steady_state(ledger=ledger, now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold,
                     publish=publish)
    pub = next(c for c in calls if c[0] == "publish")
    assert pub[1] == DEFAULT_DB_PATH  # publishes the warehouse gold just rebuilt
    assert pub[2] is ledger           # records into the same runs ledger as the cycle


def test_same_ledger_passed_to_each_stage_and_gold_recorded(last_run, tmp_path):
    calls, sweep, build_silver, build_gold, publish = _fakes()
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))
    run_steady_state(ledger=ledger, now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold,
                     publish=publish)

    # The orchestrator threads the one ledger through every stage that records itself.
    stage_ledgers = [c[-1] for c in calls if c[0] in ("sweep", "silver", "publish")]
    assert all(l is ledger for l in stage_ledgers)
    # And it records the gold rebuild itself (the other stages record their own rows).
    gold_runs = [r for r in ledger.all_runs() if r["stage"] == GOLD_STAGE]
    assert len(gold_runs) == 1
    assert gold_runs[0]["status"] == "success"
    assert gold_runs[0]["rows_written"] == 42


def test_last_run_advances_only_after_gold(last_run, tmp_path):
    calls, sweep, build_silver, build_gold, publish = _fakes()
    end = datetime(2026, 6, 26, tzinfo=timezone.utc)
    run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")), now=end,
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold,
                     publish=publish)
    assert last_run.read_text().strip() == end.isoformat()


def test_abort_mid_cycle_does_not_advance_last_run(last_run, tmp_path):
    calls, _, build_silver, build_gold, publish = _fakes()

    def failing_sweep(feed, start, end, *, bronze_root, ledger):
        raise CircuitOpen("NVD down")

    with pytest.raises(CircuitOpen):
        run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                         now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                         sweep=failing_sweep, build_silver=build_silver,
                         build_gold=build_gold, publish=publish)
    # high-water mark untouched — re-run resumes the same window.
    assert last_run.read_text().strip() == "2026-06-01T00:00:00+00:00"


# --- publish failure isolation (issue 129) ---------------------------------------------

def test_failed_publish_completes_cycle_and_advances_last_run(last_run, tmp_path):
    # The data cycle succeeded; a publish failure must not roll it back or force the next
    # cycle to re-sweep the window. The prior snapshot stays served (publish's atomic
    # pointer never advanced) and the summary carries the error for the operator.
    calls, sweep, build_silver, build_gold, _ = _fakes()

    def failing_publish(*, db_path, ledger):
        raise RuntimeError("disk full")

    end = datetime(2026, 6, 26, tzinfo=timezone.utc)
    summary = run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                               now=end, sweep=sweep, build_silver=build_silver,
                               build_gold=build_gold, publish=failing_publish)
    assert last_run.read_text().strip() == end.isoformat()  # window advanced regardless
    assert summary["publish"] is None
    assert "disk full" in summary["publish_error"]


def test_publish_skipped_when_another_publish_holds_the_stage_lock(last_run, tmp_path):
    # A standalone `python -m src.publish` in flight holds the publish stage lock. The
    # cycle skips its publish (that run is already exporting this warehouse) rather than
    # contending — same containment as a failure, but it is a skip, not an error.
    calls, sweep, build_silver, build_gold, _ = _fakes()

    def locked_publish(*, db_path, ledger):
        raise StageAlreadyRunning("publish", {"pid": 999, "host": "other",
                                              "started_at": "now"})

    end = datetime(2026, 6, 26, tzinfo=timezone.utc)
    summary = run_steady_state(ledger=RunsLedger(db_path=str(tmp_path / "l.duckdb")),
                               now=end, sweep=sweep, build_silver=build_silver,
                               build_gold=build_gold, publish=locked_publish)
    assert last_run.read_text().strip() == end.isoformat()
    assert summary["publish"] is None
    assert "already running" in summary["publish_error"]


def test_next_cycle_retries_publish_after_a_failure(last_run, tmp_path):
    calls, sweep, build_silver, build_gold, publish = _fakes()
    ledger = RunsLedger(db_path=str(tmp_path / "l.duckdb"))

    def failing_publish(*, db_path, ledger):
        raise RuntimeError("boom")

    run_steady_state(ledger=ledger, now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                     sweep=sweep, build_silver=build_silver, build_gold=build_gold,
                     publish=failing_publish)
    # The failure did not wedge anything: the next cycle runs its publish stage normally.
    summary = run_steady_state(ledger=ledger, now=datetime(2026, 6, 27, tzinfo=timezone.utc),
                               sweep=sweep, build_silver=build_silver,
                               build_gold=build_gold, publish=publish)
    assert summary["publish"]["snapshot_id"] == "20260626T000000Z-run00001"
    assert summary["publish_error"] is None
    assert [c[0] for c in calls if c[0] == "publish"] == ["publish"]


def test_cycle_records_publish_ledger_row_and_flips_pointer(last_run, tmp_path):
    # End to end at the real seams: real silver fixtures -> real gold load -> real publish
    # into a temp serve root, driven by the cycle. The publish stage lands in the same
    # runs ledger as the gold stage, and the serving pointer advances to the new snapshot.
    from src.publish.snapshot import LEDGER_STAGE as PUBLISH_STAGE
    from src.publish.snapshot import publish_snapshot, read_current
    from src.silver.cpe_dictionary import write_cpe_dictionary
    from src.silver.cwe_catalog import write_cwe_catalog
    from src.silver.epss import write_epss
    from src.silver.kev import write_kev
    from src.silver.legacy_union import transform_legacy_records
    from src.silver.writer import write_silver
    from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT
    from tests.test_publish_snapshot import _EPSS, _KEV

    silver = tmp_path / "silver"
    write_silver(transform_legacy_records(_CVE, _CPE, _CVSS), silver_root=str(silver))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(silver))
    write_kev(_KEV, silver_root=str(silver))
    write_epss(_EPSS, silver_root=str(silver))
    write_cwe_catalog([], silver_root=str(silver))
    serve_root = str(tmp_path / "serve")
    ledger = RunsLedger(db_path=str(tmp_path / "ledger.duckdb"))

    def sweep(feed, start, end, *, bronze_root, ledger):
        pass  # bronze already "landed" — silver fixtures stand in for the swept window

    def build_silver(*, bronze_root, silver_root, ledger, since):
        return {"rows_out": 0}

    def publish(*, db_path, ledger):
        return publish_snapshot(warehouse_path=db_path, serve_root=serve_root,
                                ledger=ledger)

    summary = run_steady_state(ledger=ledger, now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                               silver_root=str(silver),
                               db_path=str(tmp_path / "warehouse.duckdb"),
                               sweep=sweep, build_silver=build_silver, publish=publish)

    stages = [(r["stage"], r["status"]) for r in ledger.all_runs()]
    assert (GOLD_STAGE, "success") in stages
    assert (PUBLISH_STAGE, "success") in stages
    assert read_current(serve_root) == summary["publish"]["snapshot_id"]


def test_cycle_records_publish_ledger_row_on_failure(last_run, tmp_path):
    # A publish whose real export blows up still lands its `failed` ledger row —
    # "recorded like the other stages" holds on the failure path too — while the cycle
    # itself completes and surfaces the error in the summary.
    from src.publish.snapshot import LEDGER_STAGE as PUBLISH_STAGE
    from src.publish.snapshot import publish_snapshot

    calls, sweep, build_silver, build_gold, _ = _fakes()
    ledger = RunsLedger(db_path=str(tmp_path / "l.duckdb"))

    def publish(*, db_path, ledger):
        return publish_snapshot(warehouse_path=str(tmp_path / "missing.duckdb"),
                                serve_root=str(tmp_path / "serve"), ledger=ledger)

    summary = run_steady_state(ledger=ledger,
                               now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                               sweep=sweep, build_silver=build_silver,
                               build_gold=build_gold, publish=publish)
    assert summary["publish"] is None
    assert summary["publish_error"]
    publish_runs = [r for r in ledger.all_runs() if r["stage"] == PUBLISH_STAGE]
    assert len(publish_runs) == 1
    assert publish_runs[0]["status"] == "failed"


def test_cli_resumable_exit_on_breaker(last_run, tmp_path):
    def run(**kwargs):
        raise CircuitOpen("NVD persistently down")

    code = main([], run=run, lock=_NoLock(),
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 2


def test_cli_ok_exit_on_success(last_run, tmp_path, capsys):
    calls, sweep, build_silver, build_gold, publish = _fakes()

    def run(**kwargs):
        return run_steady_state(now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                                sweep=sweep, build_silver=build_silver,
                                build_gold=build_gold, publish=publish, **kwargs)

    code = main([], run=run, lock=_NoLock(),
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 0
    # The operator sees which snapshot the cycle published.
    assert "20260626T000000Z-run00001" in capsys.readouterr().out


def test_cli_ok_exit_and_warning_when_publish_fails(last_run, tmp_path, capsys):
    # A failed publish is reported but never fails the cycle: the data landed, the prior
    # snapshot is still served, and the next scheduled cycle retries the publish.
    calls, sweep, build_silver, build_gold, _ = _fakes()

    def failing_publish(*, db_path, ledger):
        raise RuntimeError("disk full")

    def run(**kwargs):
        return run_steady_state(now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                                sweep=sweep, build_silver=build_silver,
                                build_gold=build_gold, publish=failing_publish, **kwargs)

    code = main([], run=run, lock=_NoLock(),
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 0
    out = capsys.readouterr().out
    assert "publish did not complete" in out.lower()
    assert "disk full" in out


def test_cli_exit_3_when_already_running(last_run, tmp_path):
    # A live holder of the pipeline lock -> the second invocation does no work and exits 3.
    ran = []

    def run(**kwargs):
        ran.append(True)
        return run_steady_state(**kwargs)

    code = main([], run=run, lock=_BusyLock(),
                ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))
    assert code == 3
    assert ran == []  # the cycle body never ran under a held lock


def test_cli_lock_is_released_after_a_successful_cycle(last_run, tmp_path):
    # A real StageLock (in a temp dir) is acquired for the run and released on exit, so a
    # subsequent cycle can acquire it again rather than being wedged.
    calls, sweep, build_silver, build_gold, publish = _fakes()
    lock_dir = tmp_path / "locks"

    def run(**kwargs):
        return run_steady_state(now=datetime(2026, 6, 26, tzinfo=timezone.utc),
                                sweep=sweep, build_silver=build_silver,
                                build_gold=build_gold, publish=publish, **kwargs)

    def invoke():
        return main([], run=run, lock=StageLock(LOCK_STAGE, lock_dir=str(lock_dir)),
                    ledger_factory=lambda: RunsLedger(db_path=str(tmp_path / "l.duckdb")))

    assert invoke() == 0
    assert not (lock_dir / f"{LOCK_STAGE}.lock").exists()  # released
    assert invoke() == 0  # and re-acquirable
