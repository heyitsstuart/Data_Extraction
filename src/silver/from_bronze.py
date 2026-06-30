"""Rebuild silver from the immutable bronze tier (issue 008 — lineage capstone).

Bronze is the replay log: raw NVD envelopes landed verbatim, partitioned by feed/date
(:mod:`src.bronze.landing`). Silver is rebuildable from it with **zero API calls** — this
module is that rebuild. It globs the landed ``*.ndjson.gz`` parts, runs each envelope
through the pure :func:`src.silver.transform.transform_batch` (the same transform the
live ingest uses), and upserts the typed rows via :func:`src.silver.writer.write_silver`,
quarantining any malformed payloads to the ``_rejects`` dataset.

This is the "silver rebuilds from bronze, with no network" half of the migration's
lineage story (the other half — "gold rebuilds from silver" — is the existing
``python -m src.load --silver``). It makes no network calls *by construction*: it reads
local files and calls pure transforms; nothing here imports an HTTP client.

Memory is bounded by flushing to disk every ``flush_every`` part files rather than
materializing the whole catalog at once. Because :func:`write_silver` is an idempotent,
replace-if-newer upsert keyed by ``cve_id``, chunked flushes converge to the same silver
as a single write.
"""

import glob
import gzip
import json
import os
from datetime import date

from ..config.config import BRONZE_DIR, SILVER_DIR
from ..ledger.runs_ledger import RunsLedger
from ..logging_config import configure_logging, get_logger
from .cpe_dictionary import cpe_dictionary_path, write_cpe_dictionary
from .kev import kev_path, write_kev
from .epss import epss_path, write_epss
from .cwe_catalog import cwe_catalog_path, write_cwe_catalog
from .transform import SILVER_TABLES, SilverRecords, transform_batch
from .writer import write_rejects, write_silver

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for a bronze -> silver rebuild run.
LEDGER_STAGE = "silver_from_bronze"


def _partition_date(part_path):
    """The ``date=YYYY-MM-DD`` of a bronze part as a ``date``, or ``None`` if unknown.

    Bronze partitions on ``date=`` (published or last-modified day); the ``unknown``
    partition has no parseable date, so it returns ``None`` and is never filtered out.
    """
    for segment in part_path.replace("\\", "/").split("/"):
        if segment.startswith("date="):
            try:
                return date.fromisoformat(segment[len("date="):])
            except ValueError:
                return None
    return None


def iter_bronze_parts(bronze_root=BRONZE_DIR, since=None):
    """Yield the landed bronze part files (``feed=*/date=*/*.ndjson.gz``), sorted.

    When ``since`` (a ``date``) is given, only parts in a ``date=`` partition on or after
    it are yielded — so a steady-state incremental run transforms just the partitions its
    sweep touched rather than re-reading the whole bronze tier. The ``unknown``-date
    partition has no parseable date and is always included (it cannot be safely skipped).
    Passing ``since=None`` (the default) yields every part — the full-rebuild behaviour.
    """
    pattern = os.path.join(bronze_root, "feed=*", "date=*", "*.ndjson.gz")
    parts = sorted(glob.glob(pattern))
    if since is None:
        return parts
    return [p for p in parts
            if (d := _partition_date(p)) is None or d >= since]


def read_envelopes(part_path):
    """Read one gzipped bronze part into a list of raw NVD envelopes (one per line)."""
    envelopes = []
    with gzip.open(part_path, "rt", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                envelopes.append(json.loads(line))
    return envelopes


def build_silver_from_bronze(*, bronze_root=BRONZE_DIR, silver_root=SILVER_DIR,
                             ledger=None, flush_every=100_000, since=None):
    """Rebuild the silver tier from landed bronze parts. No network.

    Reads each bronze part, transforms it immediately to the (much smaller) typed silver
    rows, and accumulates those rows — then writes every touched partition **once** at the
    end. This matters at scale: bronze is partitioned by *modified* date but silver by
    *published* month, so a mass-mod sweep fans out across hundreds of monthly partitions.
    Writing each partition once (rather than re-reading and rewriting the whole spread on
    every chunk) keeps the rebuild from going quadratic.

    ``flush_every`` bounds peak memory by writing partial silver every N parts; each extra
    flush re-merges the partitions it touches, so the default is high enough that a normal
    sweep is a single write pass. Malformed payloads are quarantined (never fail the run).
    When a :class:`~src.ledger.runs_ledger.RunsLedger` is supplied the run is recorded as a
    single row. ``since`` (a ``date``) restricts the read to bronze partitions on or after
    it — the steady-state incremental path (issue 009), which lands a small recent window
    and so need only transform the partitions it touched; the upsert still writes only the
    affected silver months. Returns a summary dict.
    """
    parts = iter_bronze_parts(bronze_root, since=since)
    logger.info("bronze -> silver rebuild: %d bronze part(s) under %s", len(parts), bronze_root)

    totals = {"parts": len(parts), "envelopes": 0, "rows_out": 0,
              "rejects": 0, "partitions_written": 0}

    def _run():
        pending = SilverRecords()
        pending_rejects = []
        since_flush = 0

        def _flush():
            nonlocal pending, pending_rejects, since_flush
            if since_flush == 0:
                return
            rows_out = sum(len(getattr(pending, t)) for t in SILVER_TABLES)
            written = write_silver(pending, silver_root=silver_root)
            if pending_rejects:
                write_rejects(pending_rejects, silver_root=silver_root)
            totals["rows_out"] += rows_out
            totals["rejects"] += len(pending_rejects)
            totals["partitions_written"] += len(written)
            logger.info("bronze -> silver: flushed %d silver row(s) across %d partition(s)",
                        rows_out, len(written))
            pending = SilverRecords()
            pending_rejects = []
            since_flush = 0

        for part in parts:
            envelopes = read_envelopes(part)
            totals["envelopes"] += len(envelopes)
            records, rejects = transform_batch(envelopes)
            pending.extend(records)
            pending_rejects.extend(rejects)
            since_flush += 1
            if since_flush >= flush_every:
                _flush()
        _flush()
        # The CPE dictionary catalog is harvested separately (issue 009) and bronze
        # carries no titles, but gold reads silver *only* — so guarantee the dictionary
        # Parquet exists (empty if unharvested) so the gold dict join LEFT JOINs to NULL
        # rather than failing on a missing file.
        if not os.path.exists(cpe_dictionary_path(silver_root)):
            write_cpe_dictionary([], silver_root=silver_root)
        # KEV is refreshed by its own standalone job (issue 001), out of this critical
        # path, but gold reads silver *only* — so guarantee the KEV Parquet exists (empty
        # if unrefreshed) so the gold KEV fold-in / kev_dim LEFT JOIN to FALSE/NULL rather
        # than failing on a missing file.
        if not os.path.exists(kev_path(silver_root)):
            write_kev([], silver_root=silver_root)
        # Same guarantee for the EPSS catalog (issue 002), refreshed by its own job.
        if not os.path.exists(epss_path(silver_root)):
            write_epss([], silver_root=silver_root)
        # Same guarantee for the MITRE CWE catalog (issue 003), refreshed by its own job.
        if not os.path.exists(cwe_catalog_path(silver_root)):
            write_cwe_catalog([], silver_root=silver_root)
        logger.info("bronze -> silver rebuild: %d envelope(s) -> %d silver row(s), "
                    "%d reject(s), %d partition write(s)", totals["envelopes"],
                    totals["rows_out"], totals["rejects"], totals["partitions_written"])
        return totals

    if ledger is None:
        return _run()
    with ledger.run(stage=LEDGER_STAGE) as handle:
        summary = _run()
        handle.rows_in = summary["envelopes"]
        handle.rows_written = summary["rows_out"]
        handle.pages = summary["parts"]
        return summary


def main(argv=None, *, build=build_silver_from_bronze, ledger_factory=RunsLedger):
    """``python -m src.silver.from_bronze`` — rebuild silver from bronze, recorded."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m src.silver.from_bronze",
        description="Rebuild the silver tier from the immutable bronze tier with no "
                    "network calls (issue 008 lineage capstone). Transforms every landed "
                    "raw envelope and upserts typed silver rows, deduping by cve_id.",
    )
    parser.add_argument("--bronze-root", default=BRONZE_DIR,
                        help="Bronze tier root to read (default: %(default)s).")
    parser.add_argument("--silver-root", default=SILVER_DIR,
                        help="Silver tier root to upsert into (default: %(default)s).")
    parser.add_argument("--flush-every", type=int, default=100_000,
                        help="Flush to silver every N bronze parts; lower bounds memory at "
                             "the cost of extra partition re-merges (default: %(default)s).")
    parser.add_argument("--since", default=None,
                        help="Only transform bronze partitions on or after this date "
                             "(YYYY-MM-DD); default: the whole tier (full rebuild).")
    args = parser.parse_args(argv)
    configure_logging()

    since = date.fromisoformat(args.since) if args.since else None
    summary = build(bronze_root=args.bronze_root, silver_root=args.silver_root,
                    ledger=ledger_factory(), flush_every=args.flush_every, since=since)
    print(f"Silver rebuilt from bronze — read {summary['envelopes']} envelope(s) across "
          f"{summary['parts']} part(s); produced {summary['rows_out']} silver row(s) "
          f"({summary['rejects']} quarantined) across {summary['partitions_written']} "
          f"partition write(s). Recorded to the runs ledger. No network.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
