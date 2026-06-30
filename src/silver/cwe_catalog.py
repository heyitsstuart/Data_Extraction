"""Silver MITRE CWE catalog reference dataset (issue 003).

The gold ``cwe_dim`` is enriched with a human-readable ``cwe_name``, ``abstraction``, and
``description`` from the MITRE CWE catalog. For gold to read silver Parquet *only*, the
catalog must live in silver. Like KEV/EPSS and the CPE dictionary (and unlike the
month-partitioned data datasets), it is a flat reference catalog keyed by ``cwe_id``, so it
is a single flat Parquet file at ``data/silver/cwe_catalog/data.parquet``.

This module provides the typed, atomic write (mirroring the KEV writer): it always writes a
typed file — even for an empty catalog — so the gold build can ``read_parquet`` it
unconditionally and a ``cwe_id`` present in the bridge but absent from the catalog (e.g.
``NVD-CWE-noinfo``) simply LEFT JOINs to NULL attributes. The job that *populates* it is
:mod:`src.silver.refresh_cwe`.
"""

import os
import uuid

import duckdb

from ..config.config import SILVER_DIR
from ..logging_config import get_logger

logger = get_logger(__name__)

# Explicit per-column schema so an empty catalog still writes a typed, gold-readable file.
_CWE_CATALOG_SCHEMA = [
    ("cwe_id", "VARCHAR"),
    ("name", "VARCHAR"),
    ("abstraction", "VARCHAR"),
    ("description", "VARCHAR"),
]


def cwe_catalog_path(silver_root=SILVER_DIR):
    """The single flat Parquet file holding the silver MITRE CWE catalog."""
    return os.path.join(silver_root, "cwe_catalog", "data.parquet")


def write_cwe_catalog(entries, silver_root=SILVER_DIR):
    """Write the CWE catalog ``entries`` to silver Parquet atomically (temp file + rename).

    Always writes a typed file — even for an empty catalog — so the gold build can
    ``read_parquet`` it unconditionally (a bridge cwe_id absent from the catalog LEFT JOINs
    to NULL attributes). Returns the path written.
    """
    path = cwe_catalog_path(silver_root)
    cols = [c for c, _ in _CWE_CATALOG_SCHEMA]
    coldefs = ", ".join(f'"{c}" {t}' for c, t in _CWE_CATALOG_SCHEMA)
    con = duckdb.connect()
    try:
        con.execute(f"CREATE OR REPLACE TEMP TABLE _cwe ({coldefs})")
        if entries:
            placeholders = ", ".join("?" * len(cols))
            con.executemany(
                f"INSERT INTO _cwe VALUES ({placeholders})",
                [[e.get(c) for c in cols] for e in entries],
            )
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = os.path.join(os.path.dirname(path), f".tmp-{uuid.uuid4().hex}.parquet")
        con.execute(f"COPY _cwe TO '{tmp.replace(chr(92), '/')}' (FORMAT PARQUET)")
        os.replace(tmp, path)
    finally:
        con.close()
    logger.info("silver cwe catalog: wrote %d definition(s) to %s", len(entries), path)
    return path
