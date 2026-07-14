"""Aggregate & signal endpoints over the serving marts (issue 126).

Every chart and feed the frontend needs becomes a single cacheable HTTP call — no
aggregation happens at request time, because each mart *is* the aggregation, rebuilt once
per pipeline cycle. Three groups of endpoints, all serving mart rows near-verbatim:

* ``GET /aggregates/{name}`` — one endpoint per registered aggregate mart (severity
  trends, weaknesses, remediation, vendors, methodology, exploitability), returning
  ``{"items": [...]}`` with the mart's columns untouched. The slug → (table, order)
  registry below is the whole surface: a future aggregate mart is one entry here.
* ``GET /aggregates/cwe-top-25`` — the CWE-Top-25-style ranking: filter ``weakness_mart``
  to a requested year (default: the latest year present) and rank by observed volume.
  Explicitly an endpoint over the existing mart — no new table exists or is created.
* The signal endpoints: ``GET /kev/deadlines`` (the vuln manager's worklist off
  ``kev_deadline_mart``), ``GET /activity/recent`` (the homepage feed off
  ``recent_activity_mart``), and ``GET /stats/headline`` (the landing-page KPI row off
  ``headline_stats_mart``, served as a single JSON object).

NULL cohorts in the marts (a NULL base_severity trend row, a NULL attack_vector cohort, a
CWE with no catalog name) survive to the JSON unchanged — SQL NULL → JSON null, exactly as
stored. Every query is parameterized over ``request.state.snapshot`` (the read-only handle
the app skeleton resolves per request), so these endpoints inherit the ETag/cache contract
and the snapshots-only guarantee for free, and return the same 503 before the first
publish.
"""

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from .catalog import _no_snapshot, _query

router = APIRouter()

# The aggregate-mart registry: URL slug -> (mart table, response row order). The order
# clauses mirror each mart's own ORDER BY in marts.sql — the charts' natural reading
# order — restated here because the response order is part of the HTTP contract, not an
# artifact of table scan order. Only names from this dict are ever interpolated into SQL;
# the path segment itself never reaches the query text.
_AGGREGATE_MARTS = {
    "severity-trends": ("severity_trends_mart", "year, month, base_severity"),
    "weaknesses": ("weakness_mart", "year, cve_count DESC, cwe_id"),
    "remediation": ("remediation_mart",
                    "year, month, base_severity NULLS FIRST, has_patch_ref, has_vendor_advisory"),
    "vendors": ("vendor_risk_mart",
                "cve_count DESC, max_base_score DESC NULLS LAST, vendor, product"),
    "methodology": ("cvss_methodology_mart", "cvss_version, source_type"),
    "exploitability": ("exploitability_mart",
                       "attack_vector, is_analyzed, has_exploit_ref, has_patch_ref"),
}

# Default size of the Top-25-style ranking (it is, after all, a top 25).
_TOP25_LIMIT = 25


def _serve_mart(request, table, order_by, limit):
    """Serve one mart near-verbatim: ``{"items": [...]}`` in its contract order.

    ``limit`` is optional — the aggregate marts are small by construction (they are
    grouped rollups, not per-CVE tables), so the default is the whole mart, which is what
    a chart wants; a top-N consumer (e.g. a vendors leaderboard) can cap it.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return _no_snapshot()
    sql, params = f"SELECT * FROM {table} ORDER BY {order_by}", []
    if limit is not None:
        sql += " LIMIT ?"
        params.append(limit)
    return {"items": _query(snapshot, sql, params)}


# Declared before the dynamic /aggregates/{name} route so the literal path wins.
@router.get("/aggregates/cwe-top-25")
def cwe_top_25(
    request: Request,
    year: int | None = Query(None, description="Publication year to rank; defaults to the latest year in the mart."),
    limit: int = Query(_TOP25_LIMIT, ge=1, le=200),
):
    """CWE-Top-25-style ranking: ``weakness_mart`` filtered to one year, most-seen first.

    Returns ``{"year": <resolved year>, "items": [...]}`` where each item is a
    weakness_mart row plus a 1-based ``rank``. Ranked by distinct-CVE volume (avg headline
    score, then cwe_id, break ties deterministically) — the mart's KEV/EPSS/exploit
    measures ride along so the ranking can be re-cut client-side. A year with no rows
    returns an empty list, never an error.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return _no_snapshot()

    if year is None:
        # "The current year" for a Top-25 cut is the newest year with data — the mart's
        # max year — not the wall-clock year, which may have no rows yet.
        row = _query(snapshot, "SELECT max(year) AS y FROM weakness_mart", [])
        year = row[0]["y"]
        if year is None:                      # empty mart: nothing to rank
            return {"year": None, "items": []}

    items = _query(
        snapshot,
        "SELECT * FROM weakness_mart WHERE year = ? "
        "ORDER BY cve_count DESC, avg_base_score DESC NULLS LAST, cwe_id LIMIT ?",
        [year, limit],
    )
    for rank, item in enumerate(items, start=1):
        item["rank"] = rank
    return {"year": year, "items": items}


@router.get("/aggregates/{name}")
def aggregate_mart(request: Request, name: str,
                   limit: int | None = Query(None, ge=1)):
    """One aggregate mart, near-verbatim, by its registered slug; unknown slugs are 404."""
    entry = _AGGREGATE_MARTS.get(name)
    if entry is None:
        return JSONResponse(
            {"detail": f"Unknown aggregate '{name}'. Known: {sorted(_AGGREGATE_MARTS)}"},
            status_code=404)
    table, order_by = entry
    return _serve_mart(request, table, order_by, limit)


@router.get("/kev/deadlines")
def kev_deadlines(request: Request, limit: int | None = Query(None, ge=1)):
    """The KEV remediation worklist: one row per KEV CVE, most urgent deadline first.

    Rows carry the CISA dates, days_until_due / is_overdue (as of the snapshot's rebuild —
    the manifest's build timestamp says "as of when"), ransomware use, headline severity,
    EPSS, patch availability, and the KEV prose. A KEV CVE with no due date sorts last and
    keeps NULL deadline maths.
    """
    return _serve_mart(request, "kev_deadline_mart",
                       "kev_due_date NULLS LAST, cve_id", limit)


@router.get("/activity/recent")
def recent_activity(request: Request, limit: int | None = Query(None, ge=1)):
    """The homepage "what's new and dangerous" feed, most recent activity first.

    Serves ``recent_activity_mart`` — CVEs published or modified inside the trailing
    window evaluated at rebuild time — so an out-of-window warehouse yields an empty feed,
    never stale rows. Order restates the mart's: newest published-or-modified date first.
    """
    return _serve_mart(
        request, "recent_activity_mart",
        "greatest(published_date, COALESCE(last_modified_date, published_date)) DESC, cve_id",
        limit)


@router.get("/stats/headline")
def headline_stats(request: Request):
    """The landing-page KPI row as a single JSON object (the mart is one wide row).

    Totals, per-severity buckets (with the explicit unscored bucket), KEV / KEV-overdue
    counts, patch and scored-coverage shares, and the freshness marks — NULL freshness
    (e.g. no EPSS loaded) arrives as JSON null.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return _no_snapshot()
    rows = _query(snapshot, "SELECT * FROM headline_stats_mart", [])
    return rows[0]
