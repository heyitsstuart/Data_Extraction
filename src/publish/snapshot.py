"""Publish step — the versioned, immutable serving snapshot (issue 122).

The gold load rebuilds every warehouse table in place each cycle, and DuckDB is
single-writer: any long-lived reader holding the live warehouse open would collide with
the rebuild. The publish step resolves that conflict by exporting the marts into a
**versioned, immutable snapshot** that serving layers read instead of the live file.

Each publish writes a snapshot directory under ``<serve_root>/snapshots/<snapshot_id>/``
containing, driven generically off the mart registry so future marts flow through
untouched:

* one Parquet and one CSV per registered mart (``marts/<mart>.{parquet,csv}``),
* a read-only serve warehouse (``serve.duckdb``) holding the marts plus a full-text-search
  index over CVE descriptions (so the search endpoint never builds an index at request
  time), and
* a ``manifest.json`` — the contract every serving layer consumes: snapshot id, build
  timestamp, producing ledger run id, per-dataset (name, relative path, format, row
  count), and data high-water marks (max published date, EPSS score date, KEV catalog
  date).

The bundle is built into a temporary directory and **atomically renamed** into place, so
a reader never sees a half-written snapshot; the ``current`` pointer file is then flipped
with an atomic file replace. A failure anywhere before the flip leaves ``current`` on the
prior snapshot. Older snapshots are retained for a bounded window and pruned — never the
one ``current`` points at. The step is a pure export: it opens the warehouse read-only and
never touches the NVD API, silver, or the live warehouse. Like the refresh jobs it is
stage-locked and ledger-recorded, and runnable standalone (``python -m src.publish``).
"""

import argparse
import json
import os
import shutil
import uuid
from datetime import datetime, timezone

import duckdb

from ..config.config import SERVE_DIR, SERVE_RETAIN
from ..ledger.runs_ledger import RunsLedger
from ..ledger.stage_lock import StageAlreadyRunning, StageLock
from ..load.run_load import DEFAULT_DB_PATH, MART_VIEWS
from ..logging_config import configure_logging, get_logger

logger = get_logger(__name__)

# Stage name recorded in the runs ledger for a publish run, and the per-stage run-lock
# name (mirroring the refresh jobs) so a second concurrent publish exits 3.
LEDGER_STAGE = "publish"

# Exit code when another instance of this stage already holds the lock (see stage_lock).
EXIT_LOCKED = 3

# Pointer file (holds the current snapshot id), the subdirectory holding snapshots, and
# the manifest filename inside each snapshot. These name the on-disk snapshot layout that
# is the contract between this producer and every snapshot reader (e.g. the read API), so
# they live here and readers import them rather than re-hardcoding the names.
_CURRENT_FILE = "current"
_SNAPSHOTS_SUBDIR = "snapshots"
MANIFEST_NAME = "manifest.json"
_SERVE_WAREHOUSE_NAME = "serve.duckdb"

# The per-CVE catalog mart. Named here (not just in the loader's registry) because it is a
# serving contract: the FTS index is built over it, and every serving layer identifies it by
# this single name. It was also the Layer-3 carve-out until issue 175 retired that — it now
# publishes and serves like any other mart, so this name no longer means "excluded".
CATALOG_MART = "cve_catalog_mart"

# The mart the full-text-search index is built over, and its document-id / text columns
# (issue 125). Like the high-water-mark seam below, this names a specific mart + columns —
# the FTS index serves description search, which is inherently catalog-mart-specific.
_FTS_MART = CATALOG_MART
_FTS_ID_COLUMN = "cve_id"
_FTS_TEXT_COLUMN = "description"

# DuckDB derives the FTS index's schema name as `fts_main_<table>`; the search endpoint must
# know it to query `match_bm25`. Like MANIFEST_NAME / _SERVE_WAREHOUSE_NAME, this producer
# owns the on-disk contract name and readers import it rather than re-deriving the rule.
FTS_SCHEMA = f"fts_main_{_FTS_MART}"


def read_current(serve_root=SERVE_DIR):
    """The snapshot id ``current`` points at, or ``None`` if nothing is published yet."""
    try:
        with open(os.path.join(serve_root, _CURRENT_FILE), encoding="utf-8") as f:
            return f.read().strip() or None
    except FileNotFoundError:
        return None


def snapshot_dir(serve_root, snapshot_id):
    """The directory holding a published snapshot's bundle (manifest, serve db, marts)."""
    return os.path.join(serve_root, _SNAPSHOTS_SUBDIR, snapshot_id)


def read_manifest(serve_root, snapshot_id):
    """Load a snapshot's ``manifest.json`` — the discovery contract every reader consumes.

    Keeps "where the manifest lives and how it's read" in the producer that writes it, so
    the read API and the bundle server don't each re-encode the on-disk layout. Raises the
    usual filesystem/JSON errors when the snapshot is absent or incomplete; callers that
    serve arbitrary (possibly pruned) snapshot ids handle those.
    """
    with open(os.path.join(snapshot_dir(serve_root, snapshot_id), MANIFEST_NAME),
              encoding="utf-8") as f:
        return json.load(f)


def _snapshot_id(now, run_id):
    """A monotonic, derivable id: build timestamp (UTC, sortable) + a run-id suffix.

    The timestamp prefix makes ids sort lexically in build order (so pruning "oldest" is a
    plain sort); the run-id suffix keeps two publishes in the same second distinct.
    """
    ts = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{ts}-{run_id[:8]}"


def _forward(path):
    """A DuckDB-friendly path (forward slashes) — DuckDB rejects Windows backslashes."""
    return path.replace("\\", "/")


def _present_marts(con):
    """Registered marts that actually exist in the warehouse, in registry order.

    Driven off :data:`MART_VIEWS` so a mart added to the registry is published with no
    change here; filtered to those present so a partially built warehouse still publishes.
    """
    tables = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
    return [m for m in MART_VIEWS if m in tables]


def _build_serve_warehouse(warehouse_path, serve_db_path, marts):
    """Create the read-only serve warehouse holding a copy of each mart.

    The serve db is opened writable to be populated; readers open it read-only. The live
    warehouse is attached ``READ_ONLY`` so this never mutates it.
    """
    con = duckdb.connect(serve_db_path)
    try:
        con.execute(f"ATTACH '{_forward(warehouse_path)}' AS live (READ_ONLY)")
        for mart in marts:
            con.execute(f"CREATE TABLE {mart} AS SELECT * FROM live.{mart}")
        con.execute("DETACH live")
        if _FTS_MART in marts:
            _build_fts_index(con)
    finally:
        con.close()


def _build_fts_index(con):
    """Build the DuckDB full-text-search index over CVE descriptions into the serve db.

    The index ships inside the snapshot so the search endpoint (issue 125) queries it
    directly and never builds an index at request time. Default tokenizer settings (Porter
    stemmer, English stopwords) suit natural-language descriptions; ``overwrite=1`` keeps a
    re-publish of the same id idempotent. The catalog mart's grain is one row per CVE, so
    ``cve_id`` is a valid unique document identifier.
    """
    con.execute("INSTALL fts; LOAD fts;")
    con.execute(
        f"PRAGMA create_fts_index('{_FTS_MART}', '{_FTS_ID_COLUMN}', "
        f"'{_FTS_TEXT_COLUMN}', overwrite=1)")


def _export_marts(con, marts_dir, marts):
    """Export each mart to Parquet + CSV; return manifest dataset entries and total rows."""
    os.makedirs(marts_dir, exist_ok=True)
    datasets, total = [], 0
    for mart in marts:
        count = con.execute(f"SELECT count(*) FROM {mart}").fetchone()[0]
        total += count
        for fmt, ext, copy_opts in (("parquet", "parquet", "FORMAT PARQUET"),
                                    ("csv", "csv", "FORMAT CSV, HEADER")):
            rel = f"marts/{mart}.{ext}"
            dst = _forward(os.path.join(marts_dir, f"{mart}.{ext}"))
            con.execute(f"COPY (SELECT * FROM {mart}) TO '{dst}' ({copy_opts})")
            datasets.append({"name": mart, "path": rel, "format": fmt, "row_count": count})
    return datasets, total


def _iso_date(value):
    """A DATE value as an ISO string, or ``None`` — never a sentinel (null-not-sentinel)."""
    return value.isoformat() if value is not None else None


def _high_water_marks(con, marts):
    """Data freshness marks the manifest advertises: max published, EPSS, KEV dates.

    Unlike the rest of the bundle (generic over the mart registry), these marks are
    *semantic* — they name specific marts and columns, so this is the one seam that a new
    freshness mark would edit. Sourced from the marts themselves (the serve warehouse holds
    only marts): published and EPSS dates from the single-row ``headline_stats_mart``; the
    KEV catalog date as the newest ``kev_date_added`` in ``kev_deadline_mart`` (NULL when
    the KEV catalog is empty). That ``max(kev_date_added)`` is a proxy for CISA's catalog
    release date — the closest signal silver retains, since silver KEV carries no
    ``catalogVersion``/``dateReleased`` field; it can lag when a refresh adds no new CVEs.
    """
    max_pub = epss_date = kev_date = None
    if "headline_stats_mart" in marts:
        max_pub, epss_date = con.execute(
            "SELECT max_published_date, epss_score_date FROM headline_stats_mart"
        ).fetchone()
    if "kev_deadline_mart" in marts:
        kev_date = con.execute(
            "SELECT max(kev_date_added) FROM kev_deadline_mart").fetchone()[0]
    return {"max_published_date": _iso_date(max_pub),
            "epss_score_date": _iso_date(epss_date),
            "kev_catalog_date": _iso_date(kev_date)}


def _write_manifest(snapshot_bundle_dir, manifest):
    """Write ``manifest.json`` into the snapshot directory (pretty, stable key order)."""
    with open(os.path.join(snapshot_bundle_dir, MANIFEST_NAME), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)


def _flip_pointer(serve_root, snapshot_id):
    """Atomically advance ``current`` to ``snapshot_id`` (temp file + os.replace)."""
    final = os.path.join(serve_root, _CURRENT_FILE)
    tmp = os.path.join(serve_root, f".{_CURRENT_FILE}.tmp-{uuid.uuid4().hex}")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(snapshot_id)
    os.replace(tmp, final)


def _prune(snapshots_dir, retain, keep):
    """Keep the newest ``retain`` snapshots; delete older ones, never ``keep`` (current).

    Ids sort lexically in build order, so "newest" is the tail of the sorted list. Only
    committed snapshot directories are considered — in-flight ``.tmp-`` dirs are ignored.
    """
    ids = sorted(name for name in os.listdir(snapshots_dir)
                 if not name.startswith(".") and
                 os.path.isdir(os.path.join(snapshots_dir, name)))
    for old in ids[:-retain] if retain > 0 else []:
        if old == keep:
            continue
        shutil.rmtree(os.path.join(snapshots_dir, old))
        logger.info("publish: pruned old snapshot %s", old)


def _do_publish(warehouse_path, serve_root, run_id, now, retain):
    """Build one snapshot bundle, commit it atomically, flip the pointer, prune. """
    now = now or datetime.now(timezone.utc)
    snapshot_id = _snapshot_id(now, run_id)
    snapshots_dir = os.path.join(serve_root, _SNAPSHOTS_SUBDIR)
    os.makedirs(snapshots_dir, exist_ok=True)
    tmp_dir = os.path.join(snapshots_dir, f".tmp-{snapshot_id}-{uuid.uuid4().hex}")
    final_dir = snapshot_dir(serve_root, snapshot_id)

    os.makedirs(tmp_dir)
    try:
        # One read-only handle on the live warehouse for the whole export. The serve-db
        # build attaches the warehouse READ_ONLY too; concurrent readers are fine.
        con = duckdb.connect(warehouse_path, read_only=True)
        try:
            marts = _present_marts(con)
            _build_serve_warehouse(warehouse_path,
                                   os.path.join(tmp_dir, _SERVE_WAREHOUSE_NAME), marts)
            datasets, total = _export_marts(con, os.path.join(tmp_dir, "marts"), marts)
            manifest = {
                "snapshot_id": snapshot_id,
                "build_timestamp": now.astimezone(timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
                "ledger_run_id": run_id,
                "serve_warehouse": _SERVE_WAREHOUSE_NAME,
                "datasets": datasets,
                "high_water_marks": _high_water_marks(con, marts),
            }
            _write_manifest(tmp_dir, manifest)
        finally:
            con.close()
    except BaseException:
        shutil.rmtree(tmp_dir, ignore_errors=True)  # never leave a half-written bundle
        raise

    # Commit: replace any same-id snapshot (idempotent re-publish) then atomically rename
    # the complete bundle into place, and only then flip the pointer. Production ids embed
    # a unique ledger run id, so a same-id collision only happens when `now`+`run_id` are
    # pinned (tests) — the brief non-atomic rmtree→rename gap is not reachable in a normal
    # cycle, where every snapshot lands under a fresh id and `current` is never mid-swap.
    if os.path.exists(final_dir):
        shutil.rmtree(final_dir)
    os.replace(tmp_dir, final_dir)
    _flip_pointer(serve_root, snapshot_id)
    _prune(snapshots_dir, retain, keep=snapshot_id)

    logger.info("publish: snapshot %s committed (%d mart(s), %d row(s))",
                snapshot_id, len(marts), total)
    return {"snapshot_id": snapshot_id, "path": final_dir, "datasets": datasets,
            "mart_count": len(marts), "total_rows": total, "manifest": manifest}


def publish_snapshot(*, warehouse_path=DEFAULT_DB_PATH, serve_root=SERVE_DIR,
                     ledger=None, retain=SERVE_RETAIN, now=None, run_id=None):
    """Publish a versioned snapshot of ``warehouse_path`` into ``serve_root``.

    Pure export: opens the warehouse read-only and writes only under ``serve_root``. When a
    :class:`~src.ledger.runs_ledger.RunsLedger` is supplied the run is recorded as a single
    ``publish`` row and its run id becomes the snapshot's ``ledger_run_id``; otherwise a
    fresh uuid stands in. ``now``/``run_id`` are injectable so the derived snapshot id is
    deterministic in tests. Returns a summary dict (snapshot id, path, datasets, counts).
    """
    def _run(rid):
        return _do_publish(warehouse_path, serve_root, rid, now, retain)

    if ledger is None:
        return _run(run_id or uuid.uuid4().hex)
    with ledger.run(stage=LEDGER_STAGE) as handle:
        summary = _run(run_id or handle.run_id)
        handle.rows_in = summary["mart_count"]
        handle.rows_written = summary["total_rows"]
        return summary


def main(argv=None, *, publish=publish_snapshot, ledger_factory=RunsLedger, lock=None):
    """``python -m src.publish`` — publish a snapshot, stage-locked and ledger-recorded."""
    parser = argparse.ArgumentParser(
        prog="python -m src.publish",
        description="Publish a versioned, immutable serving snapshot from the built "
                    "warehouse (issue 122). Pure export; stage-locked, recorded to the "
                    "runs ledger, and runnable standalone.",
    )
    parser.add_argument("--warehouse", default=DEFAULT_DB_PATH,
                        help="Warehouse DuckDB file to publish (default: %(default)s).")
    parser.add_argument("--serve-root", default=SERVE_DIR,
                        help="Serving root to write the snapshot into (default: %(default)s).")
    parser.add_argument("--retain", type=int, default=SERVE_RETAIN,
                        help="Snapshots to retain; older ones are pruned (default: %(default)s).")
    args = parser.parse_args(argv)
    configure_logging()

    lock = lock if lock is not None else StageLock(LEDGER_STAGE)
    try:
        with lock:
            summary = publish(warehouse_path=args.warehouse, serve_root=args.serve_root,
                              ledger=ledger_factory(), retain=args.retain)
    except StageAlreadyRunning as exc:
        print(f"Publish skipped - {exc}. Not starting a second run.")
        return EXIT_LOCKED
    print(f"Publish complete - snapshot {summary['snapshot_id']} "
          f"({summary['mart_count']} mart(s), {summary['total_rows']} row(s)). "
          f"current advanced; recorded to the runs ledger.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
