"""Steady-state CPE dictionary harvest, driven off silver ``criteria`` (issue 009).

The legacy harvest re-fetched the CVE window from NVD just to recover the raw CPE
*criteria* strings (the normalized ``cpe_store`` dropped them). Bronze now preserves
``criteria`` verbatim and silver carries it on every ``cpe_match`` row — so completing
the dictionary no longer needs a single CVE re-fetch. This module reads the distinct
``criteria`` straight out of the silver ``cpe_match`` Parquet, looks up the titles/
deprecation for the names not already in the silver dictionary, and merges them back in.

That makes the harvest cheap, incremental, and resumable:

* **Off silver, no CVE re-fetch.** The candidate names come from ``read_silver_criteria``
  (a DuckDB ``SELECT DISTINCT`` over the ``cpe_match`` partitions), never from the CVE API.
* **Skips known names.** Names already in the silver dictionary Parquet are filtered out
  up front, so only the remainder is harvested.
* **Resumable.** Titles are persisted to the dictionary Parquet *per batch*, so an
  interruption (or the harvest's failure-rate breaker tripping when NVD is down) keeps
  every title gathered so far; a later run sees them as "known" and continues with the
  rest. Each run records one ``dictionary_harvest`` row to the runs ledger.

**Superseded for bulk work** (July 2026): at ~50 req/30s a ~370k-name backlog needs days
of continuous NVD uptime that its 503 storms never allow — a week of day-long runs covered
under 9% of it. :mod:`src.silver.bulk_dictionary` (mirror the whole dictionary once,
resolve criteria locally) replaced this as the way to reach coverage, with
:mod:`src.silver.refresh_dictionary` keeping the mirror current. This module remains for
small targeted top-ups (a handful of names where a live NVD answer is preferable).

    python -m src.silver.harvest_dictionary [--limit N] [--batch-size N]
"""

import argparse
import os

import duckdb

from ..config.config import SILVER_DIR
from ..extract.cpe_dictionary import HarvestAborted, HarvestBreaker, harvest_cpe_names
from ..ledger.runs_ledger import RunsLedger
from ..store.cpe_dictionary_store import to_dictionary_record
from ..logging_config import configure_logging, get_logger
from .cpe_dictionary import cpe_dictionary_path, write_cpe_dictionary

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for a dictionary-harvest run.
LEDGER_STAGE = "dictionary_harvest"

# A tripped breaker / interrupted harvest is resumable, not a crash — give it a distinct
# exit code so a wrapper can tell "retry me later" from "real failure".
EXIT_OK = 0
EXIT_RESUMABLE = 2


def read_silver_criteria(silver_root=SILVER_DIR):
    """Distinct non-null CPE ``criteria`` across the silver ``cpe_match`` partitions.

    These are the candidate names for the harvest. Returns ``[]`` when the silver
    ``cpe_match`` dataset does not exist yet (nothing to harvest).
    """
    glob = os.path.join(silver_root, "cpe_match", "month=*", "data.parquet").replace("\\", "/")
    con = duckdb.connect()
    try:
        rows = con.execute(
            f"SELECT DISTINCT criteria FROM read_parquet('{glob}') WHERE criteria IS NOT NULL"
        ).fetchall()
    except duckdb.IOException:
        return []  # no cpe_match partitions on disk yet
    finally:
        con.close()
    return [r[0] for r in rows]


def read_dictionary(silver_root=SILVER_DIR):
    """Read the current silver CPE dictionary Parquet into a list of dict rows (``[]`` if absent)."""
    path = cpe_dictionary_path(silver_root)
    if not os.path.exists(path):
        return []
    con = duckdb.connect()
    try:
        cur = con.execute("SELECT * FROM read_parquet(?)", [path.replace("\\", "/")])
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
    finally:
        con.close()


def harvest_dictionary(*, silver_root=SILVER_DIR, ledger=None,
                       harvester=harvest_cpe_names, batch_size=200, limit=None):
    """Harvest dictionary titles for CPE criteria referenced in silver. No CVE re-fetch.

    Reads the distinct ``criteria`` from silver, drops the names already in the silver
    dictionary, looks up the remainder via ``harvester`` in batches, and merges the
    resulting titles back into the dictionary Parquet — persisting after every batch so an
    interruption keeps its progress. ``limit`` caps how many new names are harvested this
    run (the rest are picked up next run); ``batch_size`` is the per-persist chunk.

    When a :class:`~src.ledger.runs_ledger.RunsLedger` is supplied the run is recorded as a
    single ``dictionary_harvest`` row (``failed`` with resume context if the breaker trips).
    Returns a summary dict.
    """
    criteria = read_silver_criteria(silver_root)
    existing = read_dictionary(silver_root)
    merged = {r["cpe_name"]: r for r in existing}  # full dictionary, rewritten on each persist
    known = set(merged)
    new_names = [c for c in dict.fromkeys(criteria) if c not in known]
    if limit is not None:
        new_names = new_names[:limit]

    totals = {"criteria": len(criteria), "known": len(known),
              "candidates": len(new_names), "written": 0}

    def persist(harvested, handle):
        """Merge a ``name -> {title, deprecated}`` map into the dictionary and rewrite it."""
        records = []
        for name, info in harvested.items():
            record = to_dictionary_record(name, info.get("title"), info.get("deprecated", False))
            if record is not None:
                merged[name] = record
                records.append(record)
        if records:
            write_cpe_dictionary(list(merged.values()), silver_root=silver_root)
            totals["written"] += len(records)
            if handle is not None:
                handle.rows_written = totals["written"]

    def _run(handle=None):
        if handle is not None:
            handle.rows_in = len(new_names)
        if not new_names:
            logger.info("dictionary harvest: nothing to do (%d criteria, %d already known)",
                        len(criteria), len(known))
            return totals
        logger.info("dictionary harvest: %d new name(s) off silver criteria in %d-name "
                    "chunks (rate-limited; up to 8 retries/lookup, shared circuit breaker)",
                    len(new_names), batch_size)
        # One breaker spans every chunk of this run, so a persistent NVD outage stops the
        # whole run rather than grinding through the remaining chunks for nothing.
        breaker = HarvestBreaker()
        for start in range(0, len(new_names), batch_size):
            chunk = new_names[start:start + batch_size]
            try:
                harvested = harvester(chunk, breaker=breaker)
            except HarvestAborted as exc:
                # Breaker tripped (NVD down): persist what this chunk gathered before the
                # abort so those successes aren't wasted, then propagate so the ledger
                # records a failed row and we stop hammering NVD. A later run resumes.
                persist(exc.harvested, handle)
                logger.warning(
                    "dictionary harvest aborted at %d/%d names; %d title(s) persisted before stopping",
                    min(start + batch_size, len(new_names)), len(new_names), totals["written"],
                )
                raise
            persist(harvested, handle)
            logger.info("dictionary harvest progress: %d/%d names processed, %d title(s) persisted",
                        min(start + batch_size, len(new_names)), len(new_names), totals["written"])
        return totals

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE) as handle:
        return _run(handle)


def main(argv=None, *, harvest=harvest_dictionary, ledger_factory=RunsLedger):
    """``python -m src.silver.harvest_dictionary`` — harvest off silver, recorded & resumable."""
    parser = argparse.ArgumentParser(
        prog="python -m src.silver.harvest_dictionary",
        description="Harvest CPE dictionary titles driven off the silver criteria column "
                    "(issue 009). No CVE re-fetch; skips known names; resumable.",
    )
    parser.add_argument("--silver-root", default=SILVER_DIR,
                        help="Silver tier root to read/write (default: %(default)s).")
    parser.add_argument("--limit", type=int, default=None,
                        help="Cap new names harvested this run (the rest resume next run).")
    parser.add_argument("--batch-size", type=int, default=200,
                        help="Names looked up per persist (default: %(default)s).")
    args = parser.parse_args(argv)
    configure_logging()

    try:
        summary = harvest(silver_root=args.silver_root, ledger=ledger_factory(),
                          limit=args.limit, batch_size=args.batch_size)
    except HarvestAborted as exc:
        print(f"Dictionary harvest paused - NVD persistently unavailable.\n  {exc}")
        print("  Titles harvested so far are persisted. Re-run the same command to resume.")
        return EXIT_RESUMABLE

    print(f"Dictionary harvest complete - {summary['criteria']} distinct criteria in silver, "
          f"{summary['known']} already known; harvested {summary['written']} new title(s) "
          f"of {summary['candidates']} candidate(s). Recorded to the runs ledger. No CVE re-fetch.")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
