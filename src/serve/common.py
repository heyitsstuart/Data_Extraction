"""Request-time helpers shared by every serve endpoint module.

The endpoint routers (:mod:`.catalog`, :mod:`.aggregates`, :mod:`.products`) all answer
from the same ``request.state.snapshot`` handle the app skeleton resolves per request;
these are the two things every one of them does with it — run a parameterized read, and
refuse with a 503 when nothing is published yet.
"""

from fastapi.responses import JSONResponse


def no_snapshot():
    """The 503 returned before the first snapshot is published (mirrors /health's 503).

    Serving reads snapshots only, so with none published there is nothing to answer from.
    A fresh response per call — Starlette responses carry per-request state.
    """
    return JSONResponse({"status": "no_snapshot"}, status_code=503)


def query(snapshot, sql, params):
    """Run a parameterized read against the snapshot and return rows as plain dicts.

    Uses a fresh cursor per call: endpoint functions run in FastAPI's threadpool, so each
    request gets its own execution context on the shared read-only connection rather than
    interleaving on one cursor. Column names come from the cursor description, so the row
    dicts mirror the mart's columns verbatim. Native Python values (``None``, ``list``,
    ``date``, ``float``) pass straight to FastAPI's encoder, which maps them to JSON
    null / array / ISO-string / number — preserving the null-not-sentinel and
    LIST-as-array contracts.
    """
    cur = snapshot.connection.cursor()
    try:
        cur.execute(sql, params)
        columns = [d[0] for d in cur.description]
        return [dict(zip(columns, row)) for row in cur.fetchall()]
    finally:
        cur.close()
