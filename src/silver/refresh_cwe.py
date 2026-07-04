"""Standalone MITRE CWE catalog refresh job (issue 003).

Fetches the MITRE CWE list via the feed client, writes it to the silver CWE catalog
Parquet, and records one ``cwe_refresh`` row to the runs ledger. Like the KEV/EPSS
refreshes (issues 001/002) and the CPE dictionary harvest, this is **not** in the
steady-state critical path: it runs on its own schedule. The CWE catalog is near-static
(it changes only when MITRE publishes a new CWE version), so this is the rarest-cadence of
the three refresh jobs.

It is a **full-snapshot replace** and therefore idempotent: each run rewrites the whole
catalog Parquet from the freshly fetched feed, so re-running is always safe.

    python -m src.silver.refresh_cwe
"""

import argparse

from ..config.config import SILVER_DIR
from ..extract.cwe_catalog import fetch_cwe_catalog
from ..ledger.runs_ledger import RunsLedger
from ..ledger.stage_lock import StageAlreadyRunning, StageLock
from ..logging_config import configure_logging, get_logger
from .cwe_catalog import write_cwe_catalog

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for a CWE-refresh run.
LEDGER_STAGE = "cwe_refresh"

# Exit code when another instance of this stage already holds the lock (see stage_lock).
EXIT_LOCKED = 3


def refresh_cwe(*, silver_root=SILVER_DIR, ledger=None, fetcher=fetch_cwe_catalog):
    """Fetch the CWE catalog and rewrite the silver CWE catalog Parquet (full replace).

    Idempotent: re-running fetches the current catalog and rewrites the whole dataset. When
    a :class:`~src.ledger.runs_ledger.RunsLedger` is supplied the run is recorded as a
    single ``cwe_refresh`` row. Returns a summary dict.
    """
    def _run(handle=None):
        records = fetcher()
        if handle is not None:
            handle.rows_in = len(records)
        write_cwe_catalog(records, silver_root=silver_root)
        if handle is not None:
            handle.rows_written = len(records)
        logger.info("cwe refresh: wrote %d weakness definition(s) to silver", len(records))
        return {"fetched": len(records), "written": len(records)}

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE) as handle:
        return _run(handle)


def main(argv=None, *, refresh=refresh_cwe, ledger_factory=RunsLedger, lock=None):
    """``python -m src.silver.refresh_cwe`` — refresh silver CWE catalog, recorded & idempotent."""
    parser = argparse.ArgumentParser(
        prog="python -m src.silver.refresh_cwe",
        description="Refresh the silver MITRE CWE catalog from the bulk CSV (issue 003). "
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
        print(f"CWE refresh skipped - {exc}. Not starting a second run.")
        return EXIT_LOCKED
    print(f"CWE refresh complete - fetched {summary['fetched']} weakness definition(s), "
          f"wrote {summary['written']} to silver. Recorded to the runs ledger.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
