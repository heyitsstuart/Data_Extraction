"""Standalone EPSS refresh job (issue 002).

Fetches the FIRST.org EPSS daily scores via the feed client, writes them to the silver
EPSS Parquet (filtered to CVEs already in silver), and records one ``epss_refresh`` row to
the runs ledger. Like the KEV refresh (issue 001) and the CPE dictionary harvest, this is
**not** in the steady-state bronze->silver->gold critical path: it runs on its own
schedule, decoupled from the NVD sweep.

It is a **full-snapshot replace** and therefore idempotent: each run rewrites the whole
EPSS reference Parquet from the freshly fetched snapshot (latest snapshot only, no dated
history), so re-running is always safe.

    python -m src.silver.refresh_epss
"""

import argparse

from ..config.config import SILVER_DIR
from ..extract.epss_feed import fetch_epss_scores
from ..ledger.runs_ledger import RunsLedger
from ..ledger.stage_lock import StageAlreadyRunning, StageLock
from ..logging_config import configure_logging, get_logger
from .epss import write_epss

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for an EPSS-refresh run.
LEDGER_STAGE = "epss_refresh"

# Exit code when another instance of this stage already holds the lock (see stage_lock).
EXIT_LOCKED = 3


def refresh_epss(*, silver_root=SILVER_DIR, ledger=None, fetcher=fetch_epss_scores):
    """Fetch the EPSS scores and rewrite the silver EPSS Parquet (full-snapshot replace).

    The writer filters the fetched scores to CVEs present in silver, so ``rows_in`` is the
    count fetched and ``rows_written`` is the count kept after filtering. Idempotent:
    re-running fetches the current snapshot and rewrites the whole dataset. When a
    :class:`~src.ledger.runs_ledger.RunsLedger` is supplied the run is recorded as a single
    ``epss_refresh`` row. Returns a summary dict.
    """
    def _run(handle=None):
        scores = fetcher()
        if handle is not None:
            handle.rows_in = len(scores)
        written = write_epss(scores, silver_root=silver_root)
        if handle is not None:
            handle.rows_written = written
        logger.info("epss refresh: fetched %d score(s), wrote %d to silver (filtered to "
                    "known CVEs)", len(scores), written)
        return {"fetched": len(scores), "written": written}

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE) as handle:
        return _run(handle)


def main(argv=None, *, refresh=refresh_epss, ledger_factory=RunsLedger, lock=None):
    """``python -m src.silver.refresh_epss`` — refresh silver EPSS, recorded & idempotent."""
    parser = argparse.ArgumentParser(
        prog="python -m src.silver.refresh_epss",
        description="Refresh the silver EPSS catalog from the FIRST.org daily feed "
                    "(issue 002). Latest snapshot only, filtered to known CVEs, "
                    "full-snapshot replace, idempotent, recorded to the runs ledger.",
    )
    parser.add_argument("--silver-root", default=SILVER_DIR,
                        help="Silver tier root to read/write (default: %(default)s).")
    args = parser.parse_args(argv)
    configure_logging()

    lock = lock if lock is not None else StageLock(LEDGER_STAGE)
    try:
        with lock:
            summary = refresh(silver_root=args.silver_root, ledger=ledger_factory())
    except StageAlreadyRunning as exc:
        print(f"EPSS refresh skipped - {exc}. Not starting a second run.")
        return EXIT_LOCKED
    print(f"EPSS refresh complete - fetched {summary['fetched']} score(s), wrote "
          f"{summary['written']} to silver (filtered to known CVEs). Recorded to the "
          f"runs ledger.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
