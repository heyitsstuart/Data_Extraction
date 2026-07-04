"""Fast, NULL-safe bulk insert into a DuckDB table via newline-delimited JSON.

DuckDB's :meth:`executemany` issues **one INSERT statement per row**, its slowest write
path — measured here at ~33 rows/s, so a full-snapshot rewrite of the ~345k-row EPSS
catalog or the ~277k-row CPE dictionary took *hours*. Multi-row ``INSERT ... VALUES`` (bound
or literal) is also slow, because DuckDB re-parses a huge statement each time (~1.3k rows/s).

The fast path is a **bulk file load**: stream the rows to a temporary NDJSON file and let
DuckDB's vectorized ``read_json`` ingest it (~15k rows/s end-to-end, seconds not hours).
JSON is chosen over CSV deliberately: JSON ``null`` is distinct from ``""``, so a Python
``None`` round-trips to SQL ``NULL`` and an empty string stays an empty string — the
pipeline's *null, not sentinel* rule. CSV would have to encode NULL as some empty/marker
string, conflating it with a legitimately empty value. Embedded commas, quotes, and
newlines in titles need no special handling — ``json.dumps`` escapes them.
"""

import json
import os
import uuid

from ..logging_config import get_logger

logger = get_logger(__name__)


def bulk_insert(con, table, schema, rows):
    """Bulk-insert ``rows`` into an existing DuckDB ``table`` via a temp NDJSON file.

    ``schema`` is the list of ``(column, duckdb_type)`` pairs describing ``table`` (the
    same ``_*_SCHEMA`` the caller used to create it); ``rows`` is an iterable of positional
    sequences whose values line up with ``schema``. ``None`` values land as SQL ``NULL``.
    A falsy ``rows`` is a no-op. Returns the number of rows inserted.
    """
    names = [c for c, _ in schema]
    tmp = os.path.join(os.environ.get("TEMP", "."), f".bulk-{uuid.uuid4().hex}.ndjson")
    written = 0
    with open(tmp, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(dict(zip(names, row)), ensure_ascii=False))
            f.write("\n")
            written += 1
    if not written:
        os.remove(tmp)
        return 0
    try:
        cols_spec = ", ".join(f'"{c}": \'{t}\'' for c, t in schema)
        col_list = ", ".join(f'"{c}"' for c in names)
        con.execute(
            f"INSERT INTO {table} ({col_list}) SELECT {col_list} "
            f"FROM read_json('{tmp.replace(chr(92), '/')}', columns={{{cols_spec}}})"
        )
    finally:
        os.remove(tmp)
    return written
