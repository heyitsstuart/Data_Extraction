"""Steady-state medallion pipeline — the permanent operating mode (issue 009).

Post-migration, a normal incremental run is no longer the legacy fetch→transform→
JSON-store path. It is the medallion flow, end to end, in sequence:

1. **Bronze** — sweep each feed's incremental window (``[last_run, now]``) and land the
   raw NVD pages verbatim (:func:`src.bronze.sweep.run_sweep`). Resumable and fault-
   tolerant; a tripped breaker pauses cleanly with progress preserved.
2. **Silver** — derive typed, deduplicated Parquet from the bronze just landed
   (:func:`src.silver.from_bronze.build_silver_from_bronze`, restricted to partitions on
   or after the window start), rewriting only the affected month partitions.
3. **Gold** — a full, idempotent rebuild of the DuckDB star + marts from silver, into the
   **live** warehouse (:func:`src.load.run_load.run_from_silver`).

Each stage records one row to the runs ledger, and ``last_run`` advances only after gold
is rebuilt — so an interruption resumes rather than skipping data. The CPE dictionary
title harvest is intentionally *not* in this critical path: it is a separate, rate-limited,
resumable job (:mod:`src.silver.harvest_dictionary`) run on its own schedule.

    python -m src.pipeline            # run (or resume) one incremental cycle
"""

import argparse
from datetime import datetime, timezone

from ..bronze.sweep import CircuitOpen, run_sweep
from ..config.config import BRONZE_DIR, SILVER_DIR
from ..ledger.runs_ledger import RunsLedger
from ..ledger.stage_lock import StageAlreadyRunning, StageLock
from ..load.run_load import DEFAULT_DB_PATH, run_from_silver
from ..logging_config import configure_logging, get_logger
from ..silver.from_bronze import build_silver_from_bronze
from .run_pipeline import _read_last_run, _write_last_run

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for the gold rebuild step of a steady-state run.
GOLD_STAGE = "gold_load"

# Per-stage run-lock name for the whole cycle. The cycle writes silver partitions and the
# live warehouse, so two overlapping cycles would race the same Parquet and collide on the
# single-writer DuckDB file — the lock refuses the second (exit 3) rather than crashing.
LOCK_STAGE = "pipeline"

# The feeds swept each cycle, published before modified (a CVE published in-window is
# landed under its publish date; later modifications land under their modified date).
FEEDS = ("published", "modified")

EXIT_OK = 0
EXIT_RESUMABLE = 2
# Exit code when another instance of this stage already holds the lock (see stage_lock).
EXIT_LOCKED = 3


def run_steady_state(*, feeds=FEEDS, bronze_root=BRONZE_DIR, silver_root=SILVER_DIR,
                     db_path=DEFAULT_DB_PATH, ledger=None, now=None,
                     sweep=run_sweep, build_silver=build_silver_from_bronze,
                     build_gold=run_from_silver):
    """Run one incremental medallion cycle: bronze → silver → gold, in sequence.

    The window is ``[last_run, now]``. Each feed is swept to bronze, silver is derived from
    the bronze landed in that window (bounded per-partition writes), and gold is rebuilt
    from silver into the live warehouse — each stage recorded to the runs ledger.
    ``last_run`` advances to ``now`` only after gold is rebuilt, so an abort mid-cycle
    resumes (the bronze sweep's own cursor + dedup absorb any overlap). Collaborators are
    injected so the cycle is testable with no network. Returns a summary dict.
    """
    ledger = ledger or RunsLedger()
    start = _read_last_run()
    end = now or datetime.now(timezone.utc)
    logger.info("steady-state cycle: window %s .. %s", start.isoformat(), end.isoformat())

    # 1. Bronze — land each feed's incremental window. run_sweep records its own
    #    bronze_sweep ledger row per feed and pins its end bound across resumes.
    for feed in feeds:
        sweep(feed, start, end, bronze_root=bronze_root, ledger=ledger)

    # 2. Silver — transform only the bronze partitions this window touched.
    silver_summary = build_silver(bronze_root=bronze_root, silver_root=silver_root,
                                  ledger=ledger, since=start.date())

    # 3. Gold — full idempotent rebuild from silver into the live warehouse, recorded.
    with ledger.run(stage=GOLD_STAGE) as handle:
        counts = build_gold(silver_dir=silver_root, db_path=db_path)
        handle.rows_written = counts.get("cve_fact", 0)

    # Advance the high-water mark only after the whole cycle succeeded.
    _write_last_run(end)
    logger.info("steady-state cycle complete: %d silver row(s), cve_fact=%d",
                silver_summary.get("rows_out", 0), counts.get("cve_fact", 0))
    return {"window_start": start, "window_end": end,
            "silver": silver_summary, "gold": counts}


def main(argv=None, *, run=run_steady_state, ledger_factory=RunsLedger, lock=None):
    """``python -m src.pipeline`` — run (or resume) one steady-state incremental cycle.

    The whole cycle is held under a per-stage lock so a second copy (a slow run overrunning
    the next scheduler tick, or a careless manual re-run) exits 3 immediately rather than
    racing silver partition writes and colliding on the single-writer live warehouse.
    """
    parser = argparse.ArgumentParser(
        prog="python -m src.pipeline",
        description="Run one incremental medallion cycle (bronze -> silver -> gold), the "
                    "default operating mode (issue 009). Resumable; each stage recorded.",
    )
    parser.parse_args(argv)
    configure_logging()

    lock = lock if lock is not None else StageLock(LOCK_STAGE)
    try:
        with lock:
            summary = run(ledger=ledger_factory())
    except StageAlreadyRunning as exc:
        print(f"Cycle skipped - {exc}. Not starting a second run.")
        return EXIT_LOCKED
    except CircuitOpen as exc:
        print(f"Cycle paused - NVD persistently unavailable.\n  {exc}")
        print("  Progress is preserved (durable bronze cursor + last_run). Re-run to resume.")
        return EXIT_RESUMABLE

    counts = summary["gold"]
    print(f"Steady-state cycle complete - window {summary['window_start'].isoformat()} .. "
          f"{summary['window_end'].isoformat()}.")
    print(f"  silver rows this cycle: {summary['silver'].get('rows_out', 0)}")
    print(f"  gold cve_fact: {counts.get('cve_fact', 0)}. Each stage recorded to the runs ledger.")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
