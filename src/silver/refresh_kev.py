"""Standalone CISA KEV refresh job (issue 001).

Fetches the CISA KEV catalog via the feed client, writes it to the silver KEV Parquet,
and records one ``kev_refresh`` row to the runs ledger. Like the CPE dictionary harvest,
this is **not** in the steady-state bronze->silver->gold critical path: it runs on its own
schedule, decoupled from the NVD sweep, so KEV's daily cadence is independent.

It is a **full-snapshot replace** and therefore idempotent: each run rewrites the whole
KEV reference Parquet from the freshly fetched feed, so re-running is always safe (KEV
publishes a complete snapshot each time, so wholesale replace is simpler and more correct
than an incremental merge).

    python -m src.silver.refresh_kev
"""

import argparse

from ..config.config import SILVER_DIR
from ..extract.kev_feed import fetch_kev_catalog
from ..ledger.runs_ledger import RunsLedger
from ..ledger.stage_lock import StageAlreadyRunning, StageLock
from ..logging_config import configure_logging, get_logger
from .kev import write_kev

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for a KEV-refresh run.
LEDGER_STAGE = "kev_refresh"

# Exit code when another instance of this stage already holds the lock (see stage_lock).
EXIT_LOCKED = 3


def refresh_kev(*, silver_root=SILVER_DIR, ledger=None, fetcher=fetch_kev_catalog):
    """Fetch the KEV catalog and rewrite the silver KEV Parquet (full-snapshot replace).

    Idempotent: re-running fetches the current snapshot and rewrites the whole dataset.
    When a :class:`~src.ledger.runs_ledger.RunsLedger` is supplied the run is recorded as a
    single ``kev_refresh`` row (``rows_in``/``rows_written`` = entries fetched/written).
    Returns a summary dict.
    """
    def _run(handle=None):
        records = fetcher()
        if handle is not None:
            handle.rows_in = len(records)
        write_kev(records, silver_root=silver_root)
        if handle is not None:
            handle.rows_written = len(records)
        logger.info("kev refresh: wrote %d known-exploited entr(y/ies) to silver", len(records))
        return {"fetched": len(records), "written": len(records)}

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE) as handle:
        return _run(handle)


def main(argv=None, *, refresh=refresh_kev, ledger_factory=RunsLedger, lock=None):
    """``python -m src.silver.refresh_kev`` — refresh silver KEV, recorded & idempotent."""
    parser = argparse.ArgumentParser(
        prog="python -m src.silver.refresh_kev",
        description="Refresh the silver CISA KEV catalog from the bulk feed (issue 001). "
                    "Full-snapshot replace, idempotent, recorded to the runs ledger.",
    )
    parser.add_argument("--silver-root", default=SILVER_DIR,
                        help="Silver tier root to write into (default: %(default)s).")
    args = parser.parse_args(argv)
    configure_logging()

    lock = lock if lock is not None else StageLock(LEDGER_STAGE)
    try:
        with lock:
            summary = refresh(silver_root=args.silver_root, ledger=ledger_factory())
    except StageAlreadyRunning as exc:
        print(f"KEV refresh skipped - {exc}. Not starting a second run.")
        return EXIT_LOCKED
    print(f"KEV refresh complete - fetched {summary['fetched']} known-exploited "
          f"entr(y/ies), wrote {summary['written']} to silver. Recorded to the runs ledger.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
