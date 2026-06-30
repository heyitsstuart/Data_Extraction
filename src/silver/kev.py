"""Silver CISA KEV reference dataset (issue 001).

The gold star folds the KEV prioritization signals onto ``cve_fact`` and builds a
``kev_dim`` from KEV's descriptive text. For gold to read silver Parquet *only*, KEV must
live in silver. Like the CPE dictionary (and unlike the month-partitioned data datasets),
KEV is a small reference catalog keyed by ``cve_id``, so it is a single flat Parquet file
at ``data/silver/kev/data.parquet``.

This module provides the typed, atomic write (mirroring the CPE dictionary writer): it
always writes a typed file — even for an empty catalog — so the gold build can
``read_parquet`` it unconditionally and a CVE with no KEV entry simply LEFT JOINs to
FALSE/NULL. The job that *populates* it is :mod:`src.silver.refresh_kev`.

Dates are stored as VARCHAR ISO strings here (as the silver ``cve`` dataset stores
``published``); the gold build ``TRY_CAST``s them to ``DATE`` so SLA/overdue math is exact.
"""

import os
import uuid

import duckdb

from ..config.config import SILVER_DIR
from ..logging_config import get_logger

logger = get_logger(__name__)

# Explicit per-column schema so an empty catalog still writes a typed, gold-readable file.
_KEV_SCHEMA = [
    ("cve_id", "VARCHAR"),
    ("vendor_project", "VARCHAR"),
    ("product", "VARCHAR"),
    ("vulnerability_name", "VARCHAR"),
    ("date_added", "VARCHAR"),
    ("short_description", "VARCHAR"),
    ("required_action", "VARCHAR"),
    ("due_date", "VARCHAR"),
    ("known_ransomware_use", "BOOLEAN"),
]


def kev_path(silver_root=SILVER_DIR):
    """The single flat Parquet file holding the silver CISA KEV catalog."""
    return os.path.join(silver_root, "kev", "data.parquet")


def write_kev(entries, silver_root=SILVER_DIR):
    """Write the KEV ``entries`` to silver Parquet atomically (temp file + rename).

    Always writes a typed file — even for an empty catalog — so the gold build can
    ``read_parquet`` it unconditionally (a CVE absent from KEV LEFT JOINs to FALSE/NULL).
    Returns the path written.
    """
    path = kev_path(silver_root)
    cols = [c for c, _ in _KEV_SCHEMA]
    coldefs = ", ".join(f'"{c}" {t}' for c, t in _KEV_SCHEMA)
    con = duckdb.connect()
    try:
        con.execute(f"CREATE OR REPLACE TEMP TABLE _kev ({coldefs})")
        if entries:
            placeholders = ", ".join("?" * len(cols))
            con.executemany(
                f"INSERT INTO _kev VALUES ({placeholders})",
                [[e.get(c) for c in cols] for e in entries],
            )
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = os.path.join(os.path.dirname(path), f".tmp-{uuid.uuid4().hex}.parquet")
        con.execute(f"COPY _kev TO '{tmp.replace(chr(92), '/')}' (FORMAT PARQUET)")
        os.replace(tmp, path)
    finally:
        con.close()
    logger.info("silver kev: wrote %d entr(y/ies) to %s", len(entries), path)
    return path
