"""Silver EPSS reference dataset (issue 002).

The gold star folds the EPSS scores onto ``cve_fact``. For gold to read silver Parquet
*only*, EPSS must live in silver. Like KEV and the CPE dictionary (and unlike the
month-partitioned data datasets), EPSS is a flat reference catalog keyed by ``cve_id``, so
it is a single flat Parquet file at ``data/silver/epss/data.parquet``.

Two EPSS-specific rules, both from the PRD's current-state philosophy:

* **Latest snapshot only.** Each refresh rewrites the whole file from the freshly fetched
  snapshot; no dated history rows are kept.
* **Filtered to known CVEs.** EPSS publishes a score for *every* CVE that exists; we keep
  only the rows whose ``cve_id`` is already present in the silver ``cve`` dataset, so the
  reference stays scoped to the warehouse (CVEs ingested later pick up EPSS on the next
  refresh). The filter lives **here in the writer** so it is enforced however the writer
  is called.

Always writes a typed file — even when empty — so the gold build can ``read_parquet`` it
unconditionally and a CVE with no EPSS row simply LEFT JOINs to NULL. The job that
*populates* it is :mod:`src.silver.refresh_epss`. ``score_date`` is stored as a VARCHAR ISO
date string (as silver ``cve`` stores ``published``); the gold build ``TRY_CAST``s it to
``DATE``.
"""

import glob
import os
import uuid

import duckdb

from ..config.config import SILVER_DIR
from ..logging_config import get_logger
from .bulk_insert import bulk_insert

logger = get_logger(__name__)

# Explicit per-column schema so an empty dataset still writes a typed, gold-readable file.
_EPSS_SCHEMA = [
    ("cve_id", "VARCHAR"),
    ("epss_score", "DOUBLE"),
    ("epss_percentile", "DOUBLE"),
    ("score_date", "VARCHAR"),
]


def epss_path(silver_root=SILVER_DIR):
    """The single flat Parquet file holding the silver EPSS catalog."""
    return os.path.join(silver_root, "epss", "data.parquet")


def _cve_glob(silver_root):
    """Forward-slashed glob over the silver ``cve`` month partitions (for read_parquet)."""
    return os.path.join(silver_root, "cve", "month=*", "data.parquet").replace("\\", "/")


def known_cve_ids(silver_root=SILVER_DIR):
    """The set of ``cve_id``s present in the silver ``cve`` dataset.

    Returns an empty set when the silver ``cve`` dataset does not exist yet (nothing is
    "known", so EPSS is filtered to nothing — referenced-only).
    """
    con = duckdb.connect()
    try:
        rows = con.execute(
            f"SELECT DISTINCT cve_id FROM read_parquet('{_cve_glob(silver_root)}')"
        ).fetchall()
    except duckdb.IOException:
        return set()  # no silver cve partitions on disk yet
    finally:
        con.close()
    return {r[0] for r in rows}


def write_epss(entries, silver_root=SILVER_DIR):
    """Write the EPSS ``entries`` to silver Parquet atomically, filtered to known CVEs.

    Keeps only entries whose ``cve_id`` is present in the silver ``cve`` dataset
    (referenced-only), then writes them as the latest snapshot (full replace). Always
    writes a typed file — even when the filtered result is empty. Returns the number of
    rows written (after filtering), so callers can record an accurate ``rows_written``.

    The whole snapshot (~345k scores) is staged with a single bulk insert and filtered to
    known CVEs by a SQL semi-join against the silver ``cve`` partitions — no per-row insert
    and no 345k-entry Python set. EPSS publishes a score for *every* CVE, so ``entries`` is
    large; the row-by-row path this replaced took hours.
    """
    path = epss_path(silver_root)
    cols = [c for c, _ in _EPSS_SCHEMA]
    coldefs = ", ".join(f'"{c}" {t}' for c, t in _EPSS_SCHEMA)
    have_cve = bool(glob.glob(_cve_glob(silver_root)))
    con = duckdb.connect()
    try:
        con.execute(f"CREATE OR REPLACE TEMP TABLE _fetched ({coldefs})")
        bulk_insert(con, "_fetched", _EPSS_SCHEMA, ([e.get(c) for c in cols] for e in entries))

        con.execute(f"CREATE OR REPLACE TEMP TABLE _epss ({coldefs})")
        if have_cve:
            # Semi-join to the known-CVE set in SQL (referenced-only) — no Python round-trip.
            con.execute(
                "INSERT INTO _epss SELECT * FROM _fetched WHERE cve_id IN "
                f"(SELECT cve_id FROM read_parquet('{_cve_glob(silver_root)}'))"
            )
        written = con.execute("SELECT COUNT(*) FROM _epss").fetchone()[0]

        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = os.path.join(os.path.dirname(path), f".tmp-{uuid.uuid4().hex}.parquet")
        con.execute(f"COPY _epss TO '{tmp.replace(chr(92), '/')}' (FORMAT PARQUET)")
        os.replace(tmp, path)
    finally:
        con.close()
    logger.info("silver epss: wrote %d of %d score(s) (filtered to known CVEs) to %s",
                written, len(entries), path)
    return written
