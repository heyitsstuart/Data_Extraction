"""Silver CPE dictionary dataset (issue 007).

The gold ``cpe_dim`` enriches products with a title and a deprecation flag harvested
from the NVD CPE dictionary. For gold to read silver Parquet *only* (no JSON-store
reads), the dictionary must also live in silver. Unlike the month-partitioned data
datasets, the dictionary is a small reference catalog keyed by ``cpe_name``, so it is a
single flat Parquet file at ``data/silver/cpe_dictionary/data.parquet``.

The harvest that *populates* this catalog (driven off silver ``criteria``) is issue 009;
this module just provides the typed, atomic write so the catalog is silver-resident and
the gold build can ``read_parquet`` it like every other dataset.
"""

import os
import uuid

import duckdb

from ..config.config import SILVER_DIR
from ..logging_config import get_logger
from .bulk_insert import bulk_insert

logger = get_logger(__name__)

# Mirrors the legacy cpe_dictionary_store.json shape so the gold dict join is unchanged.
# ``update`` is a SQL keyword, so identifiers are quoted on use.
_DICT_SCHEMA = [
    ("cpe_name", "VARCHAR"), ("part", "VARCHAR"), ("vendor", "VARCHAR"),
    ("product", "VARCHAR"), ("version", "VARCHAR"), ("update", "VARCHAR"),
    ("edition", "VARCHAR"), ("target_software", "VARCHAR"),
    ("target_hardware", "VARCHAR"), ("title", "VARCHAR"), ("is_deprecated", "BOOLEAN"),
]


def cpe_dictionary_path(silver_root=SILVER_DIR):
    """The single flat Parquet file holding the silver CPE dictionary catalog."""
    return os.path.join(silver_root, "cpe_dictionary", "data.parquet")


def write_cpe_dictionary(entries, silver_root=SILVER_DIR):
    """Write the CPE dictionary ``entries`` to silver Parquet atomically (temp + rename).

    Always writes a typed file — even for an empty catalog — so the gold build can
    ``read_parquet`` it unconditionally (an empty catalog LEFT JOINs to NULL titles).
    Returns the path written.
    """
    path = cpe_dictionary_path(silver_root)
    cols = [c for c, _ in _DICT_SCHEMA]
    coldefs = ", ".join(f'"{c}" {t}' for c, t in _DICT_SCHEMA)
    con = duckdb.connect()
    try:
        con.execute(f"CREATE OR REPLACE TEMP TABLE _dict ({coldefs})")
        # Bulk insert (chunked multi-row VALUES): the catalog is ~277k rows and is
        # rewritten in full on every resolve, so the row-by-row path this replaced took
        # hours. Bound params keep NULL titles as NULL and need no escaping for titles
        # carrying commas/quotes.
        bulk_insert(con, "_dict", _DICT_SCHEMA, ([e.get(c) for c in cols] for e in entries))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = os.path.join(os.path.dirname(path), f".tmp-{uuid.uuid4().hex}.parquet")
        con.execute(f"COPY _dict TO '{tmp.replace(chr(92), '/')}' (FORMAT PARQUET)")
        os.replace(tmp, path)
    finally:
        con.close()
    logger.info("silver cpe dictionary: wrote %d entr(y/ies) to %s", len(entries), path)
    return path
