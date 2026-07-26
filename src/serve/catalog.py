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
``[]``. FastAPI's encoder renders ``datetime.date`` values (``published_date``, KEV/EPSS
dates) as ISO strings — the mart resolves ``published_date_key`` to a real DATE at build
time (issue 147), so no consumer re-derives the date string from the YYYYMMDD key.

These endpoints read ``request.state.snapshot`` — the read-only snapshot handle the app
skeleton (issue 123) resolves and hot-swaps per request — so they inherit its ETag, caching,
and "snapshots only, never the live warehouse" guarantees for free.
"""

import duckdb
from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from ..logging_config import get_logger
from ..publish.snapshot import FTS_SCHEMA
from .common import no_snapshot, query

logger = get_logger(__name__)

router = APIRouter()

# The one table these endpoints read. The catalog mart's grain is one row per CVE, so a
# `cve_id` equality is a unique lookup and `cve_id` is a stable, unique keyset key.
_MART = "cve_catalog_mart"

# Default and maximum page sizes for the list endpoint, and the (smaller) default for
# search. Keyset pagination keeps deep list pages cheap, but a bound still caps any single
# response; search returns a ranked top-N, so a tighter default fits.
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 200
_SEARCH_LIMIT = 20


# Which score a severity filter is asking about (issue 158 follow-up).
#
#   "any" (the DEFAULT) - NVD's rating where it has one, the CNA's/vendor's where it does
#                         not. This is what almost everyone means by "show me the critical
#                         ones", and it is the safe default: on the real catalog, filtering
#                         NVD-only hides 8,793 CRITICAL CVEs, 85 of them in CISA KEV (14
#                         with confirmed ransomware use). A filter that silently omits
#                         known-exploited criticals fails in the direction that gets someone
#                         breached.
#   "nvd"               - strictly NVD's own Primary rating, for provenance-sensitive
#                         questions ("what has NIST actually assessed?") and for reconciling
#                         a query against the aggregate marts, which are NVD-only by design.
#
# Every returned row carries `score_provenance`, so "any" never hides which source rated a
# CVE -- it widens recall without blurring attribution.
_SCORE_SOURCES = {"any": "effective_base_severity", "nvd": "base_severity"}
DEFAULT_SCORE_SOURCE = "any"


def _filters(*, severity, is_kev, epss_min, vendor, cwe, year, has_patch,
             score_source=DEFAULT_SCORE_SOURCE):
    """Build the conjunctive WHERE fragments + ordered params for the supplied filters.

    Every clause is parameterized; only filters the caller actually passed contribute one.
    A NULL signal never satisfies a threshold/equality clause, so filtering by a signal
    naturally drops the coverage-gap rows for that query while leaving them in unfiltered
    lists.

    ``score_source`` selects which severity column a ``severity`` filter reads; it is inert
    for every other filter. The column name comes from :data:`_SCORE_SOURCES`, never from
    the caller's string, so an unknown value cannot reach the SQL text.
    """
    clauses, params = [], []
    if severity is not None:
        # NVD severities are stored upper-case (CRITICAL/HIGH/...); normalize the input so
        # a lower-case query still matches.
        column = _SCORE_SOURCES[score_source]
        clauses.append(f"{column} = ?")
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
    score_source: str = Query(
        DEFAULT_SCORE_SOURCE,
        pattern="^(any|nvd)$",
        description="Which score `severity` filters on: 'any' (NVD's, else the CNA's — "
                    "the default) or 'nvd' (NVD's Primary rating only).",
    ),
):
    """Filterable, keyset-paginated CVE list off ``cve_catalog_mart``.

    Returns ``{"items": [...], "next_cursor": <cve_id or null>}``. ``next_cursor`` is the
    last row's ``cve_id`` when the page filled to ``limit`` (more may follow) and ``null``
    on the final page. Pass it back as ``cursor`` to fetch the next page.

    ``severity`` matches the best available rating by default — see :data:`_SCORE_SOURCES`.
    Pass ``score_source=nvd`` for the strictly-NVD cohort the aggregate marts count.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()

    clauses, params = _filters(severity=severity, is_kev=is_kev, epss_min=epss_min,
                               vendor=vendor, cwe=cwe, year=year, has_patch=has_patch,
                               score_source=score_source)
    if cursor is not None:
        clauses.append("cve_id > ?")
        params.append(cursor)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM {_MART} {where} ORDER BY cve_id LIMIT ?"
    items = query(snapshot, sql, [*params, limit])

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
        return no_snapshot()

    rows = query(snapshot, f"SELECT * FROM {_MART} WHERE cve_id = ?", [cve_id])
    if not rows:
        return JSONResponse({"detail": f"CVE {cve_id} not found"}, status_code=404)
    return rows[0]


# How long a shed caller is told to wait. Searches take on the order of a second, so the
# congestion this sheds clears in about that long — a larger figure would push clients away
# for far longer than the condition lasts.
_RETRY_AFTER_SECONDS = 2


def _search_busy():
    """The 503 for a search shed at capacity — retryable, and labelled so a client knows it.

    Shares the status code with :func:`no_snapshot` because both mean "not now", but carries
    a distinct ``status`` and a ``Retry-After``: this one clears on its own in a moment,
    while the other does not clear until a snapshot exists. A client that cannot tell them
    apart would either retry forever or give up too early.
    """
    return JSONResponse({"status": "search_busy"}, status_code=503,
                        headers={"Retry-After": str(_RETRY_AFTER_SECONDS)})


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
        return no_snapshot()
    if not q.strip():
        return {"items": []}

    # Rank the query's matches and return the best `limit` of them. The score is computed in
    # a subquery and EXCLUDEd from the output so search rows carry exactly the mart's columns
    # — the same shape and serialization as the list/detail endpoints.
    #
    # This query is as cheap as it gets, which is why the endpoint is bounded below rather
    # than optimized here: `match_bm25` already confines its work to the postings of the
    # query's own terms, so the prefilter issue 181 proposed gains nothing, and ranking at
    # the index to fetch wide rows only for the survivors gains ~1.2-1.7x at the cost of
    # re-implementing DuckDB's tokenizer/stemmer/stopwords (which measurably diverged).
    sql = (
        f"SELECT * EXCLUDE (__score) FROM ("
        f"  SELECT *, {FTS_SCHEMA}.match_bm25({_MART}.cve_id, ?) AS __score FROM {_MART}"
        f") WHERE __score IS NOT NULL ORDER BY __score DESC, cve_id LIMIT ?"
    )
    # Bound the concurrent work, not the query (issue 181). Ranking costs ~0.5-1.5s of CPU
    # whatever `limit` says, and varying `q` gives every request its own cache key, so this
    # is where a public caller could otherwise spend the box's CPU without limit.
    with request.app.state.search_admission.admit() as admitted:
        if not admitted:
            return _search_busy()
        try:
            return {"items": query(snapshot, sql, [q, limit])}
        except duckdb.Error as exc:
            # match_bm25 needs the FTS extension loaded (done at snapshot open). If the
            # serving host couldn't load it, degrade to a clear 503 rather than a 500 — a
            # query miss returns [], but a missing capability is not a miss.
            logger.warning("serve: search unavailable (%s)", exc)
            return JSONResponse({"status": "search_unavailable"}, status_code=503)
