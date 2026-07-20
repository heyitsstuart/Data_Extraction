"""Aggregate & signal endpoints over the serving marts (issue 126).

Every chart and feed the frontend needs becomes a single cacheable HTTP call — no
aggregation happens at request time, because each mart *is* the aggregation, rebuilt once
per pipeline cycle. Three groups of endpoints, all serving mart rows near-verbatim:

* ``GET /aggregates/{name}`` — one endpoint per registered aggregate mart (severity
  trends, weaknesses, remediation, vendors, methodology, exploitability), returning
  ``{"items": [...]}`` with the mart's columns untouched. The slug → (table, order)
  registry below is the whole surface: a future aggregate mart is one entry here.
  ``vendors`` alone is bounded (issue 151): its mart is per (vendor, product) — 120k+
  rows, not a small rollup — so a literal route serves a top-N (default 20, ``?limit=``)
  instead of the whole mart.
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

from .common import no_snapshot, query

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

# Default and maximum bound for the vendors top-N (issue 151). vendor_risk_mart is per
# (vendor, product) — 120k+ rows in production — so unlike its sibling marts it is NOT
# small by construction, and its endpoint is the one bounded aggregate: the Analytics
# page draws 20 bars, so it fetches ~20 rows. The cap mirrors the catalog list's max.
_VENDORS_LIMIT = 20
_VENDORS_MAX_LIMIT = 200


def _serve_mart(request, table, order_by):
    """Serve one mart near-verbatim: ``{"items": [...]}``, whole, in its contract order.

    Deliberately no paging or limit: the marts here are grouped rollups (small by
    construction), the whole mart is what a chart wants, and a single parameterless URL is
    what caches best — one response per snapshot, no query-string fragmentation.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()
    return {"items": query(snapshot, f"SELECT * FROM {table} ORDER BY {order_by}", [])}


# Declared before the dynamic /aggregates/{name} route so the literal path wins.
@router.get("/aggregates/cwe-top-25")
def cwe_top_25(
    request: Request,
    year: int | None = Query(None, description="Publication year to rank; defaults to the latest year in the mart."),
    limit: int = Query(_TOP25_LIMIT, ge=1, le=200),
):
    """CWE-Top-25-style ranking: ``weakness_mart`` filtered to one year, most-seen first.

    Returns ``{"year": <resolved year>, "items": [...]}`` where each item is a
    weakness_mart row plus a 1-based ``rank``. Ranked by distinct-CVE volume; average
    headline score and then cwe_id break ties deterministically. The mart's
    KEV/EPSS/exploit measures ride along so the ranking can be re-cut client-side. A year
    with no rows returns an empty list, never an error.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()

    if year is None:
        # "The current year" for a Top-25 cut is the newest year with data — the mart's
        # max year — not the wall-clock year, which may have no rows yet.
        row = query(snapshot, "SELECT max(year) AS y FROM weakness_mart", [])
        year = row[0]["y"]
        if year is None:                      # empty mart: nothing to rank
            return {"year": None, "items": []}

    items = query(
        snapshot,
        "SELECT * FROM weakness_mart WHERE year = ? "
        "ORDER BY cve_count DESC, avg_base_score DESC NULLS LAST, cwe_id LIMIT ?",
        [year, limit],
    )
    for rank, item in enumerate(items, start=1):
        item["rank"] = rank
    return {"year": year, "items": items}


# Declared before the dynamic /aggregates/{name} route so the literal path wins — the
# "vendors" registry entry below stays the single source for the table + contract order,
# but requests never reach the unbounded dynamic handler for it.
@router.get("/aggregates/vendors")
def vendors_top_n(
    request: Request,
    limit: int = Query(_VENDORS_LIMIT, ge=1, le=_VENDORS_MAX_LIMIT),
):
    """The one bounded aggregate (issue 151): a server-side top-N over ``vendor_risk_mart``.

    Its siblings serve their mart whole because those marts are small grouped rollups;
    vendor_risk_mart is per (vendor, product) — 120k+ rows — so serving it whole shipped
    the entire mart to draw 20 bars (prototype finding #6). Returns ``{"items": [...]}``
    with at most ``limit`` rows (default 20), cut top-first in the mart's contract order
    (cve_count, then max score); a mart shorter than the bound is served whole. Same
    snapshot/ETag/cache contract as every other aggregate.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()
    table, order_by = _AGGREGATE_MARTS["vendors"]
    return {"items": query(
        snapshot, f"SELECT * FROM {table} ORDER BY {order_by} LIMIT ?", [limit])}


@router.get("/aggregates/{name}")
def aggregate_mart(request: Request, name: str):
    """One aggregate mart, near-verbatim, by its registered slug; unknown slugs are 404."""
    entry = _AGGREGATE_MARTS.get(name)
    if entry is None:
        return JSONResponse(
            {"detail": f"Unknown aggregate '{name}'. Known: {sorted(_AGGREGATE_MARTS)}"},
            status_code=404)
    table, order_by = entry
    return _serve_mart(request, table, order_by)


@router.get("/kev/deadlines")
def kev_deadlines(request: Request):
    """The KEV remediation worklist: one row per KEV CVE, most urgent deadline first.

    Rows carry the CISA dates, days_until_due / is_overdue (as of the snapshot's rebuild —
    the manifest's build timestamp says "as of when"), ransomware use, headline severity,
    EPSS, patch availability, and the KEV prose. A KEV CVE with no due date sorts last and
    keeps NULL deadline maths.
    """
    return _serve_mart(request, "kev_deadline_mart", "kev_due_date NULLS LAST, cve_id")


@router.get("/activity/recent")
def recent_activity(request: Request):
    """The homepage "what's new and dangerous" feed, most recent activity first.

    Serves ``recent_activity_mart`` — CVEs published or modified inside the trailing
    window evaluated at rebuild time — so an out-of-window warehouse yields an empty feed,
    never stale rows. Order restates the mart's: newest published-or-modified date first.
    """
    return _serve_mart(
        request, "recent_activity_mart",
        "greatest(published_date, COALESCE(last_modified_date, published_date)) DESC, cve_id")


@router.get("/stats/headline")
def headline_stats(request: Request):
    """The landing-page KPI row as a single JSON object (the mart is one wide row).

    Totals, per-severity buckets (with the explicit unscored bucket), KEV / KEV-overdue
    counts, patch and scored-coverage shares, and the freshness marks — NULL freshness
    (e.g. no EPSS loaded) arrives as JSON null.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()
    rows = query(snapshot, "SELECT * FROM headline_stats_mart", [])
    return rows[0]
