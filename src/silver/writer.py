"""Silver writer — month-partitioned Parquet upsert (issue 005, slice 2).

Merges a batch of :class:`~src.silver.transform.SilverRecords` into the silver tier on
disk: ``data/silver/<table>/month=YYYY-MM/data.parquet``, one Parquet file per
partition. Built on DuckDB (no pyarrow needed); the same engine gold reads with, so the
gold read swap stays a near 1:1 ``read_json_auto`` -> ``read_parquet`` change.

Guarantees
----------
* **Only affected partitions are rewritten.** A batch touches only the months present
  in it; every other partition file is left byte-for-byte untouched.
* **Upsert, replace-if-newer, deduped by cve_id.** Because a CVE's published month is
  stable, all of a CVE's rows always live in the same month partition across every
  table. So per affected month we decide, once, which incoming cve_ids *win* — new
  ones, or ones whose ``last_modified`` is newer than the stored row (ties keep the
  stored row, mirroring :func:`src.transform.merger._compare_timestamps`). A winner's
  existing rows are dropped and its incoming rows inserted across all five tables; a
  loser's incoming rows are discarded. One row per cve_id survives.
* **Atomic.** Each partition is written to a temp file and ``os.replace``-d into place; the
  temp is cleaned up even when the write fails, so a failed run leaves no orphan behind.
* **No intermediate on disk.** Rows reach DuckDB as a bound JSON payload, not a temp NDJSON
  file, so the Parquet is the only file written (see :mod:`src.silver.json_bind`).

Quarantined payloads from the transform are persisted by :func:`write_rejects` to an
append-only ``_rejects`` NDJSON dataset, so a bad record is durably captured, not lost.
"""

import gzip
import json
import os
import uuid

import duckdb

from ..config.config import SILVER_DIR
from ..transform.merger import _compare_timestamps
from ..logging_config import get_logger
from . import json_bind
from .transform import SILVER_TABLES

logger = get_logger(__name__)

# Explicit per-table column schema (name -> DuckDB type). Defining it here keeps the
# Parquet schema stable and lets us write a typed, even-if-empty partition. ``update``
# is a SQL keyword, so every identifier is quoted on use.
_TABLE_SCHEMA = {
    "cve": [
        ("cve_id", "VARCHAR"), ("description", "VARCHAR"), ("published", "VARCHAR"),
        ("last_modified", "VARCHAR"), ("vuln_status", "VARCHAR"),
        ("source_identifier", "VARCHAR"), ("month", "VARCHAR"),
    ],
    "cpe_match": [
        ("cve_id", "VARCHAR"), ("criteria", "VARCHAR"), ("part", "VARCHAR"),
        ("vendor", "VARCHAR"), ("product", "VARCHAR"), ("version", "VARCHAR"),
        ("update", "VARCHAR"), ("edition", "VARCHAR"), ("target_software", "VARCHAR"),
        ("target_hardware", "VARCHAR"), ("version_start_including", "VARCHAR"),
        ("version_start_excluding", "VARCHAR"), ("version_end_including", "VARCHAR"),
        ("version_end_excluding", "VARCHAR"), ("is_vulnerable", "BOOLEAN"),
        ("month", "VARCHAR"),
    ],
    "cvss": [
        ("cve_id", "VARCHAR"), ("cvss_version", "VARCHAR"), ("source_type", "VARCHAR"),
        ("source_identifier", "VARCHAR"), ("vector_string", "VARCHAR"),
        ("attack_vector", "VARCHAR"), ("attack_complexity", "VARCHAR"),
        ("privileges_required", "VARCHAR"), ("user_interaction", "VARCHAR"),
        ("scope", "VARCHAR"), ("confidentiality_impact", "VARCHAR"),
        ("integrity_impact", "VARCHAR"), ("availability_impact", "VARCHAR"),
        ("base_severity", "VARCHAR"), ("base_score", "DOUBLE"),
        ("exploitability_score", "DOUBLE"), ("impact_score", "DOUBLE"),
        ("month", "VARCHAR"),
    ],
    "reference": [
        ("cve_id", "VARCHAR"), ("url", "VARCHAR"), ("source", "VARCHAR"),
        ("tags", "VARCHAR[]"), ("month", "VARCHAR"),
    ],
    "cwe": [
        ("cve_id", "VARCHAR"), ("cwe_id", "VARCHAR"), ("cwe_type", "VARCHAR"),
        ("month", "VARCHAR"),
    ],
}


def partition_path(silver_root, table, month):
    """Hive-style partition file: ``<root>/<table>/month=<YYYY-MM>/data.parquet``."""
    return os.path.join(silver_root, table, f"month={month}", "data.parquet")


def _read_partition(con, path):
    """Read an existing partition Parquet into a list of dict rows (``[]`` if absent)."""
    if not os.path.exists(path):
        return []
    cur = con.execute("SELECT * FROM read_parquet(?)", [path.replace("\\", "/")])
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def _write_partition(con, table, path, rows):
    """Write ``rows`` to ``path`` as Parquet atomically.

    Rows are bulk-loaded through DuckDB's native JSON reader rather than a row-by-row
    ``executemany``, which is orders of magnitude slower. They are handed over as a single
    *bound* JSON payload rather than via a temp NDJSON file (see
    :mod:`src.silver.json_bind`): same vectorized reader, but the only file this function
    creates is the Parquet itself, so there is no intermediate for an on-access virus
    scanner to quarantine mid-write.

    The Parquet is written to a temp sibling and ``os.replace``-d into place, so a reader
    sees either the old file or the whole new one. If the write fails the temp sibling is
    removed rather than left behind as an orphan.
    """
    schema = _TABLE_SCHEMA[table]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_parquet = os.path.join(os.path.dirname(path), f".tmp-{uuid.uuid4().hex}.parquet")
    target = tmp_parquet.replace(chr(92), "/")

    try:
        if rows:
            con.execute(
                f"COPY ({json_bind.select_sql(schema)}) TO '{target}' (FORMAT PARQUET)",
                [json_bind.payload(schema, rows)],
            )
        else:
            # Empty partition: write a typed, zero-row Parquet so the schema is still defined.
            coldefs = ", ".join(f'"{c}" {t}' for c, t in schema)
            con.execute(f"CREATE OR REPLACE TEMP TABLE _stage ({coldefs})")
            con.execute(f"COPY _stage TO '{target}' (FORMAT PARQUET)")
        os.replace(tmp_parquet, path)
    finally:
        # A successful os.replace already consumed the temp, so this only bites on failure.
        # Tolerant of an absent file: the error that got us here is worth more than a
        # FileNotFoundError raised from the cleanup path.
        if os.path.exists(tmp_parquet):
            try:
                os.remove(tmp_parquet)
            except OSError:
                logger.warning("silver writer: could not remove temp %s", tmp_parquet)


def _winning_cve_ids(incoming_cve_rows, existing_cve_rows):
    """The cve_ids whose incoming version should win (new, or newer ``last_modified``)."""
    existing_lm = {r["cve_id"]: r["last_modified"] for r in existing_cve_rows}
    winners = set()
    for r in incoming_cve_rows:
        cid = r["cve_id"]
        if cid not in existing_lm or _compare_timestamps(r["last_modified"], existing_lm[cid]) > 0:
            winners.add(cid)
    return winners


def _newest_cve_per_id(rows):
    """Collapse incoming cve rows to one per cve_id (newest ``last_modified`` wins).

    The incoming batch itself can carry the same cve_id more than once — bronze is
    append-only and a breaker-interrupted sweep re-lands overlapping pages, so a rebuild
    sees a CVE in several part files. Without this, those duplicate cve rows would all
    survive and inflate ``cve_fact`` (which is one row per cve row). Ties keep the first
    seen, mirroring the replace-if-newer rule.
    """
    best = {}
    for r in rows:
        cid = r["cve_id"]
        cur = best.get(cid)
        if cur is None or _compare_timestamps(r["last_modified"], cur["last_modified"]) > 0:
            best[cid] = r
    return list(best.values())


def _dedupe_rows(rows, cols):
    """Drop exact-duplicate rows (re-landed identical pages), preserving first-seen order."""
    seen = set()
    out = []
    for r in rows:
        key = tuple(tuple(v) if isinstance(v, list) else v for v in (r.get(c) for c in cols))
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def write_silver(records, silver_root=SILVER_DIR):
    """Upsert a batch of silver records into month-partitioned Parquet.

    Rewrites only the month partitions the batch touches; within each, applies
    replace-if-newer by cve_id across all five tables. Duplicate cve_ids within the
    incoming batch are collapsed (newest wins) and exact-duplicate child rows dropped, so
    a rebuild over re-landed bronze parts still yields one row per cve_id. Returns a dict
    of ``{(table, month): row_count}`` for the partitions written.
    """
    # Bucket every table's rows by month in a single pass. Doing this once is O(rows);
    # the previous per-month list comprehension was O(months x rows), which is fine for a
    # small incremental batch but goes quadratic on a bulk rebuild that spans hundreds of
    # published-month partitions.
    by_month = {table: {} for table in SILVER_TABLES}
    for table in SILVER_TABLES:
        bucket = by_month[table]
        for row in getattr(records, table):
            bucket.setdefault(row["month"], []).append(row)
    months = {month for table in SILVER_TABLES for month in by_month[table]}
    if not months:
        return {}

    con = duckdb.connect()
    written = {}
    try:
        for month in months:
            incoming_cve = _newest_cve_per_id(by_month["cve"].get(month, []))
            existing_cve = _read_partition(con, partition_path(silver_root, "cve", month))
            winners = _winning_cve_ids(incoming_cve, existing_cve)

            for table in SILVER_TABLES:
                incoming = (incoming_cve if table == "cve"
                            else _dedupe_rows(by_month[table].get(month, []),
                                              [c for c, _ in _TABLE_SCHEMA[table]]))
                path = partition_path(silver_root, table, month)
                existing = (existing_cve if table == "cve"
                            else _read_partition(con, path))
                if not existing and not winners:
                    continue  # nothing to write for this table/month
                kept = [r for r in existing if r["cve_id"] not in winners]
                added = [r for r in incoming if r["cve_id"] in winners]
                merged = kept + added
                _write_partition(con, table, path, merged)
                written[(table, month)] = len(merged)
    finally:
        con.close()

    logger.info("silver writer: wrote %d partition(s) across months %s",
                len(written), sorted(months))
    return written


def write_rejects(rejects, silver_root=SILVER_DIR):
    """Append quarantined payloads to the ``_rejects`` NDJSON dataset (append-only).

    Returns the part-file path written, or ``None`` when there is nothing to quarantine.
    """
    if not rejects:
        return None
    reject_dir = os.path.join(silver_root, "_rejects")
    os.makedirs(reject_dir, exist_ok=True)
    path = os.path.join(reject_dir, f"part-{uuid.uuid4().hex}.ndjson")
    with open(path, "w", encoding="utf-8") as f:
        for r in rejects:
            f.write(json.dumps(r, ensure_ascii=False))
            f.write("\n")
    logger.warning("silver writer: quarantined %d payload(s) to %s", len(rejects), path)
    return path
