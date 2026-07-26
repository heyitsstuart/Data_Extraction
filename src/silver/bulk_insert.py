"""Fast, NULL-safe bulk insert into a DuckDB table via JSON.

DuckDB's :meth:`executemany` issues **one INSERT statement per row**, its slowest write
path — measured here at ~33 rows/s, so a full-snapshot rewrite of the ~345k-row EPSS
catalog or the ~277k-row CPE dictionary took *hours*. Multi-row ``INSERT ... VALUES`` (bound
or literal) is also slow, because DuckDB re-parses a huge statement each time (~1.3k rows/s).

The fast path is a **bulk JSON load** through DuckDB's vectorized reader, handed over as a
bound payload rather than a temporary NDJSON file (~19k rows/s at dictionary scale, within a
quarter of the ~23k rows/s the temp-file version managed — seconds, not hours). Writing no
file also means no on-access virus scanner can quarantine an intermediate mid-load; see
:mod:`src.silver.json_bind` for that rationale.

JSON is chosen over CSV deliberately: JSON ``null`` is distinct from ``""``, so a Python
``None`` round-trips to SQL ``NULL`` and an empty string stays an empty string — the
pipeline's *null, not sentinel* rule. CSV would have to encode NULL as some empty/marker
string, conflating it with a legitimately empty value. Embedded commas, quotes, and
newlines in titles need no special handling — ``json.dumps`` escapes them.
"""

from . import json_bind
from ..logging_config import get_logger

logger = get_logger(__name__)


def bulk_insert(con, table, schema, rows):
    """Bulk-insert ``rows`` into an existing DuckDB ``table`` via bound JSON payloads.

    ``schema`` is the list of ``(column, duckdb_type)`` pairs describing ``table`` (the
    same ``_*_SCHEMA`` the caller used to create it); ``rows`` is an iterable of positional
    sequences whose values line up with ``schema``. ``None`` values land as SQL ``NULL``.
    A falsy ``rows`` is a no-op. Returns the number of rows inserted.
    """
    names = [c for c, _ in schema]
    col_list = ", ".join(f'"{c}"' for c in names)
    sql = f"INSERT INTO {table} ({col_list}) {json_bind.select_sql(schema)}"
    written = 0
    # Chunked so a large feed's payload never has to be held whole: ``rows`` is consumed
    # lazily, one batch in memory at a time.
    for batch in json_bind.chunks(dict(zip(names, row)) for row in rows):
        con.execute(sql, [json_bind.payload(schema, batch)])
        written += len(batch)
    return written
