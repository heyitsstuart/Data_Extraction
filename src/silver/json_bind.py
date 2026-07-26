"""Row -> DuckDB handoff that never touches the filesystem.

The silver writers need a *bulk* path into DuckDB: :meth:`executemany` issues one INSERT
per row (~33 rows/s here), so a 278k-row dictionary rewrite took hours. The fast path used
to be a temp NDJSON file read back by DuckDB's vectorized ``read_json``. That works, but it
puts pipeline data on disk in a format on-access virus scanners inspect as *script* — a
CVE description quoting an XSS proof-of-concept is enough to trip a JavaScript-obfuscation
heuristic, and a scanner that quarantines the temp file between the write and DuckDB's open
fails the run with an ``IOException``. Path exclusions fix that only on the machine they are
configured on.

So the rows are handed over **in memory instead**: the batch is serialised to one JSON array
and passed as a single *bound parameter*, which DuckDB expands through the same vectorized
JSON reader (``from_json`` over the explicit per-column structure). Measured at ~19k rows/s
versus ~23k for the temp-file path — same order, and nothing is written to disk, so there is
no file for a scanner to quarantine on any machine.

JSON is kept over CSV deliberately: JSON ``null`` is distinct from ``""``, so a Python
``None`` round-trips to SQL ``NULL`` and an empty string stays an empty string — the
pipeline's *null, not sentinel* rule. Because the payload travels as a bound parameter,
embedded quotes, newlines, backslashes and non-BMP characters need no escaping.

Only the *structure* (column names and DuckDB types) is interpolated into SQL. Callers pass
the same ``_*_SCHEMA`` module constants they used to CREATE the table, never user input.
"""

import json

# Rows per bound payload. Caps peak memory on large feeds (the CPE dictionary is ~278k
# rows) without giving up the vectorized read; a COPY of a single partition passes its
# rows in one batch, which is well under this.
CHUNK_ROWS = 50_000


def _structure(schema):
    """DuckDB ``from_json`` structure literal for a JSON array of ``schema``-shaped objects."""
    inner = ", ".join(f'"{c}": "{t}"' for c, t in schema)
    return f"[{{{inner}}}]"


def select_sql(schema):
    """A one-parameter ``SELECT`` expanding a bound JSON array into ``schema``-typed rows.

    The single ``?`` takes the string from :func:`payload`. Columns are projected explicitly
    and quoted, so schema order is preserved and SQL keywords (``update``) stay legal.
    """
    proj = ", ".join(f'r."{c}"' for c, _ in schema)
    return (f"WITH _j AS (SELECT UNNEST(from_json(?::JSON, '{_structure(schema)}')) AS r) "
            f"SELECT {proj} FROM _j")


def payload(schema, rows):
    """Serialise ``rows`` (dicts) to the JSON array literal :func:`select_sql` expects.

    A column missing from a row lands as JSON ``null`` -> SQL ``NULL``.
    """
    cols = [c for c, _ in schema]
    return json.dumps([{c: r.get(c) for c in cols} for r in rows], ensure_ascii=False)


def chunks(rows, size=None):
    """Yield ``rows`` in lists of at most ``size``, consuming ``rows`` lazily.

    Keeps peak memory bounded to one payload when the caller streams a large generator.
    ``size`` defaults to :data:`CHUNK_ROWS`, read at call time so it stays adjustable.
    """
    size = size or CHUNK_ROWS
    batch = []
    for row in rows:
        batch.append(row)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch
