"""CVE list, detail & search endpoints over ``cve_catalog_mart`` (issues 124, 125).

The frontend's list page, detail page, and free-text search each become a single HTTP call
with no star join at request time — the catalog mart already folds every signal onto one row
per CVE. Three endpoints, all serving catalog rows:

* ``GET /cves`` — a filterable, **keyset-paginated** list. Filters mirror the mart's
  columns (severity, is_kev, EPSS threshold, vendor, CWE, publication year, patch
  availability). Pagination walks ``cve_id`` with ``WHERE cve_id > :cursor`` (never OFFSET),
  so deep pages stay cheap and rows never repeat or skip. Unscored / unenriched CVEs stay in
  the results with NULL signals — coverage gaps stay visible, never silently truncated.
* ``GET /cves/{cve_id}`` — one catalog row, or ``404``.
* ``GET /search`` — free-text search over CVE descriptions, ranked best-match first, using
  the FTS index the publish step ships inside the snapshot (issue 125). A query that matches
  nothing returns an empty list, not an error.

Every query is parameterized (the public surface never executes user SQL), and every
response honours the warehouse serialization contracts: SQL NULL → JSON null
(null-not-sentinel survives the wire), DuckDB LIST columns → JSON arrays, empty lists stay
``[]``. FastAPI's encoder renders ``datetime.date`` values (KEV/EPSS dates) as ISO strings.

These endpoints read ``request.state.snapshot`` — the read-only snapshot handle the app
skeleton (issue 123) resolves and hot-swaps per request — so they inherit its ETag, caching,
and "snapshots only, never the live warehouse" guarantees for free.
"""

import duckdb
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from ..logging_config import get_logger
from ..publish.snapshot import FTS_SCHEMA

logger = get_logger(__name__)

router = APIRouter()

def _no_snapshot():
    """The 503 returned before the first snapshot is published (mirrors /health's 503).

    Serving reads snapshots only, so with none published there is nothing to answer from.
    A fresh response per call — Starlette responses carry per-request state.
    """
    return JSONResponse({"status": "no_snapshot"}, status_code=503)

# The one table these endpoints read. The catalog mart's grain is one row per CVE, so a
# `cve_id` equality is a unique lookup and `cve_id` is a stable, unique keyset key.
_MART = "cve_catalog_mart"

# Default and maximum page sizes for the list endpoint, and the (smaller) default for
# search. Keyset pagination keeps deep list pages cheap, but a bound still caps any single
# response; search returns a ranked top-N, so a tighter default fits.
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 200
_SEARCH_LIMIT = 20


def _query(snapshot, sql, params):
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


def _filters(*, severity, is_kev, epss_min, vendor, cwe, year, has_patch):
    """Build the conjunctive WHERE fragments + ordered params for the supplied filters.

    Every clause is parameterized; only filters the caller actually passed contribute one.
    A NULL signal never satisfies a threshold/equality clause, so filtering by a signal
    naturally drops the coverage-gap rows for that query while leaving them in unfiltered
    lists.
    """
    clauses, params = [], []
    if severity is not None:
        # NVD severities are stored upper-case (CRITICAL/HIGH/...); normalize the input so
        # a lower-case query still matches.
        clauses.append("base_severity = ?")
        params.append(severity.upper())
    if is_kev is not None:
        clauses.append("is_kev = ?")
        params.append(is_kev)
    if epss_min is not None:
        clauses.append("epss_score >= ?")
        params.append(epss_min)
    if vendor is not None:
        clauses.append("list_contains(top_vendors, ?)")
        params.append(vendor)
    if cwe is not None:
        clauses.append("list_contains(cwe_ids, ?)")
        params.append(cwe)
    if year is not None:
        # published_date_key is a YYYYMMDD integer; every key in year Y falls in
        # [Y*10000, Y*10000+9999]. A NULL key (no published date) is outside any range and
        # so is excluded by a year filter.
        clauses.append("published_date_key BETWEEN ? AND ?")
        params.extend([year * 10000, year * 10000 + 9999])
    if has_patch is not None:
        clauses.append("has_patch_ref = ?")
        params.append(has_patch)
    return clauses, params


@router.get("/cves")
def list_cves(
    request: Request,
    limit: int = Query(_DEFAULT_LIMIT, ge=1, le=_MAX_LIMIT),
    cursor: str | None = Query(None, description="Return CVEs whose id sorts after this."),
    severity: str | None = None,
    is_kev: bool | None = None,
    epss_min: float | None = Query(None, ge=0.0, le=1.0),
    vendor: str | None = None,
    cwe: str | None = None,
    year: int | None = None,
    has_patch: bool | None = None,
):
    """Filterable, keyset-paginated CVE list off ``cve_catalog_mart``.

    Returns ``{"items": [...], "next_cursor": <cve_id or null>}``. ``next_cursor`` is the
    last row's ``cve_id`` when the page filled to ``limit`` (more may follow) and ``null``
    on the final page. Pass it back as ``cursor`` to fetch the next page.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return _no_snapshot()

    clauses, params = _filters(severity=severity, is_kev=is_kev, epss_min=epss_min,
                               vendor=vendor, cwe=cwe, year=year, has_patch=has_patch)
    if cursor is not None:
        clauses.append("cve_id > ?")
        params.append(cursor)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM {_MART} {where} ORDER BY cve_id LIMIT ?"
    items = _query(snapshot, sql, [*params, limit])

    # A full page means there may be more; a short page is the last. Keying the cursor off
    # the last returned id (not an offset) is what keeps pages gap-free under a moving
    # snapshot and cheap at depth.
    next_cursor = items[-1]["cve_id"] if len(items) == limit else None
    return {"items": items, "next_cursor": next_cursor}


@router.get("/cves/{cve_id}")
def get_cve(request: Request, cve_id: str):
    """One catalog row for ``cve_id``; ``404`` if no such CVE, ``503`` before first publish."""
    snapshot = request.state.snapshot
    if snapshot is None:
        return _no_snapshot()

    rows = _query(snapshot, f"SELECT * FROM {_MART} WHERE cve_id = ?", [cve_id])
    if not rows:
        return JSONResponse({"detail": f"CVE {cve_id} not found"}, status_code=404)
    return rows[0]


@router.get("/search")
def search_cves(
    request: Request,
    q: str = Query(..., description="Free-text query over CVE descriptions."),
    limit: int = Query(_SEARCH_LIMIT, ge=1, le=_MAX_LIMIT),
):
    """Free-text search over CVE descriptions, ranked best-match first (issue 125).

    Queries the FTS index the publish step shipped inside the snapshot — no index is built
    at request time. Returns ``{"items": [...]}`` of catalog rows in descending relevance,
    serialized exactly like :func:`list_cves`. A blank query or one that matches nothing
    returns an empty list, never an error.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return _no_snapshot()
    if not q.strip():
        return {"items": []}

    # Score every row against the query, keep the matches (non-NULL score), and order by
    # relevance (cve_id breaks ties deterministically). The score is computed in a subquery
    # and EXCLUDEd from the output so search rows carry exactly the mart's columns — the same
    # shape and serialization as the list/detail endpoints.
    sql = (
        f"SELECT * EXCLUDE (__score) FROM ("
        f"  SELECT *, {FTS_SCHEMA}.match_bm25({_MART}.cve_id, ?) AS __score FROM {_MART}"
        f") WHERE __score IS NOT NULL ORDER BY __score DESC, cve_id LIMIT ?"
    )
    try:
        return {"items": _query(snapshot, sql, [q, limit])}
    except duckdb.Error as exc:
        # match_bm25 needs the FTS extension loaded (done at snapshot open). If the serving
        # host couldn't load it, degrade to a clear 503 rather than a 500 — a query miss
        # returns [], but a missing capability is not a miss.
        logger.warning("serve: search unavailable (%s)", exc)
        return JSONResponse({"status": "search_unavailable"}, status_code=503)
