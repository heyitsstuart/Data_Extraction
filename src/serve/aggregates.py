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
  ``kev_deadline_mart``, ranked ransomware-first per issue 146), ``GET /activity/recent``
  (the console's recent-activity feed over ``recent_activity_mart`` — the one endpoint that
  genuinely aggregates at request time, see below), and ``GET /stats/headline`` (the
  landing-page KPI row off ``headline_stats_mart``, served as a single JSON object).

``/activity/recent`` is the exception to "the mart is the aggregation" (issue 144). NVD
mass-modifies the catalog — ~337k CVEs were re-stamped on 2026-06-16/17 — so the mart's
raw rows are ~349k of reindex noise in which nothing new is visible. The suppression is
done HERE, at request time, rather than in the pipeline: the treatment is a reading of the
data (what counts as noise, how dangerous is dangerous) and readings change far more often
than a warehouse should be rebuilt, so ``marts.sql`` stays untouched and the ~60 rows this
returns are computed over the read-only snapshot per request.

NULL cohorts in the marts (a NULL base_severity trend row, a NULL attack_vector cohort, a
CWE with no catalog name) survive to the JSON unchanged — SQL NULL → JSON null, exactly as
stored. Every query is parameterized over ``request.state.snapshot`` (the read-only handle
the app skeleton resolves per request), so these endpoints inherit the ETag/cache contract
and the snapshots-only guarantee for free, and return the same 503 before the first
publish.
"""

import statistics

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

# The ceiling on every ``?limit=`` in this module, mirroring the catalog list's max: past
# a couple of hundred rows the caller wants /cves or the Parquet bundle, not a signal feed.
_MAX_LIMIT = 200

# Default bound for the vendors top-N (issue 151). vendor_risk_mart is per (vendor,
# product) — 120k+ rows in production — so unlike its sibling marts it is NOT small by
# construction, and its endpoint is the one bounded aggregate: the Analytics page draws 20
# bars, so it fetches ~20 rows.
_VENDORS_LIMIT = 20

# The KEV worklist's ranking (issue 146), stated once. Ransomware use leads because it is
# the binary "weaponized right now" signal; the EPSS band (an ordinal built into the mart)
# breaks the wall of 1.000 scores below it; the CVSS base score and then the id make the
# order total and deterministic. Mirrored by kev_deadline_mart's own ORDER BY, so the
# Parquet copy and this endpoint agree on what "most urgent" means.
_KEV_RANKING = ("known_ransomware_use DESC NULLS LAST, epss_band DESC NULLS LAST, "
                "base_score DESC NULLS LAST, cve_id")

# --- the recent-activity feed (issue 144) ----------------------------------------------
# How many rows each strand serves by default. A feed is a glanceable digest, not a catalog
# page — /cves and /search are where you go for volume.
_ACTIVITY_LIMIT = 25

# A mass re-stamp has to pass BOTH of these tests. Relative: the day's modified-count
# exceeds this multiple of the window's median daily count — it is unlike the rest of the
# window. Absolute: it also covers at least this share of the whole catalog — it is at a
# scale no amount of individual curation reaches.
#
# The relative test alone is not enough, which the 2026-07-21 snapshot showed plainly: with
# a median of 36 modifications a day it flagged six ordinary busy days (402–1,195 CVEs) and
# would have dropped a third of the window's activity as "noise". Organic days there peaked
# at 0.34% of the catalog; the real event, 2026-06-16/17, re-stamped ~96% of it. 5% sits an
# order of magnitude clear of both, so nothing plausible sits near the cut in either
# direction.
_ANOMALY_FACTOR = 10
_ANOMALY_CATALOG_SHARE = 0.05

# "Dangerous" for the second strand. The EPSS cut is issue 146's own HIGH band boundary
# rather than a second opinion about what a high probability is.
_HIGH_EPSS = 0.50

# A row's activity day is the date of the activity itself: publication for a newly-landed
# CVE, the modification for a re-touched one — never the later of the two, which would date
# a CVE published on Monday and re-stamped on Tuesday to Tuesday. Written once because it is
# read three times (the daily counts, the anomaly exclusion, and the feed's own ordering)
# and all three have to mean the same thing. Assumes the mart is aliased `r`.
_ACTIVITY_DAY = ("CASE WHEN r.activity_kind = 'new' THEN r.published_date "
                 "ELSE COALESCE(r.last_modified_date, r.published_date) END")

# The feed's danger ranking: known-exploited first, then the headline score, then EPSS,
# with the activity day and the id as deterministic tiebreaks. Both strands share it — a
# feed that ranked "new" by recency and "active" by danger would be two different lists
# wearing one design.
_ACTIVITY_RANKING = ("is_kev DESC NULLS LAST, base_score DESC NULLS LAST, "
                     "epss_score DESC NULLS LAST, activity_day DESC, cve_id")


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
    limit: int = Query(_VENDORS_LIMIT, ge=1, le=_MAX_LIMIT),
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
def kev_deadlines(
    request: Request,
    limit: int | None = Query(
        None, ge=1, le=_MAX_LIMIT,
        description="Serve only the top N of the ranking; omit for the whole worklist."),
):
    """The KEV remediation worklist: one row per KEV CVE, most dangerous first.

    Ranked ransomware-first (issue 146): ``known_ransomware_use``, then the mart's ordinal
    ``epss_band``, then the CVSS base score, then the id. The deadline is deliberately NOT
    the ranking — being past a CISA due date is true of 99.6% of the catalog, so ordering by
    it lines up three years of equally-overdue rows in id order and buries whatever is being
    exploited today. Rows still carry the CISA dates and days_until_due / is_overdue (as of
    the snapshot's rebuild — the manifest's build timestamp says "as of when") as per-row
    context, alongside severity, EPSS + band, patch availability and the KEV prose.

    ``?limit=`` serves the top N of that ranking — what the Console tab's KEV teaser wants
    (issue 153). Omitted, the whole worklist is served: it is one row per KEV CVE (~1.6k),
    small by construction, and the worklist page wants all of it.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()
    sql = f"SELECT * FROM kev_deadline_mart ORDER BY {_KEV_RANKING}"
    if limit is None:
        return {"items": query(snapshot, sql, [])}
    return {"items": query(snapshot, sql + " LIMIT ?", [limit])}


def _anomaly_days(daily, catalog_total):
    """The mass re-stamp days among ``[(day, modified_count), ...]`` (issue 144).

    A day is an anomaly when it is both unlike the rest of the window (more than
    ``_ANOMALY_FACTOR`` times the median daily count) and large against the catalog itself
    (at least ``_ANOMALY_CATALOG_SHARE`` of it). Both tests are needed: the relative one
    alone calls a busy Tuesday a reindex, and an absolute one alone would need a magic
    number that ages as the catalog grows.

    The median (not the mean) is the relative baseline precisely because the anomaly is
    inside the sample: one 337k day drags a mean above every real day, and the test would
    then flag nothing. It is floored at 1 so a window of otherwise-silent days cannot make
    "2 modifications" an anomaly against a median of zero; and a window with a single
    modified day yields nothing at all, because one day cannot be anomalous relative to
    itself. A catalog size that could not be read leaves only the relative test standing —
    the older, looser rule — rather than suppressing nothing or everything.
    """
    if len(daily) < 2:
        return []
    threshold = _ANOMALY_FACTOR * max(statistics.median(count for _, count in daily), 1)
    floor = _ANOMALY_CATALOG_SHARE * (catalog_total or 0)
    return [{"day": day, "modified_count": count}
            for day, count in daily if count > threshold and count >= floor]


@router.get("/activity/recent")
def recent_activity(
    request: Request,
    limit: int = Query(_ACTIVITY_LIMIT, ge=1, le=_MAX_LIMIT,
                       description="Rows per strand."),
):
    """The console's recent-activity feed: two danger-ranked strands (issue 144).

    Reads ``recent_activity_mart`` — CVEs published or modified inside the trailing window
    evaluated at rebuild time, so an out-of-window warehouse yields an empty feed, never
    stale rows — and returns ``{"anomaly_days": [...], "new": [...], "active": [...]}``:

    * **new** — published inside the window. The genuinely-new work.
    * **active** — published earlier but modified inside the window on a NON-anomaly day,
      AND dangerous (KEV, or CRITICAL/HIGH, or EPSS at least the HIGH band). This is the
      "old but crucial" catch, and ``last_modified_date`` is the only discriminator
      available: the pipeline captures no change history, so *what* changed is unknowable
      (tracked out of scope on the map) and "it moved, and it matters" is the honest read.
    * **anomaly_days** — the re-stamp days excluded from *active*: days both unlike the
      rest of the window and covering a share of the catalog no curation process reaches.
      Reported rather than silently dropped, so a page can say what it is not showing.
    * **anomaly_rule** — the two thresholds that test produced them. Served because the
      Methodology tab (issue 156) documents the suppression, and a page that restated the
      numbers would be a second copy of them: the rule lives here, in one place, and the
      description reads it off this response.

    Accepted limit: a genuine edit made *on* an anomaly day is collateral-dropped from this
    one windowed feed. It stays present everywhere else — the severity counts, search, the
    KEV worklist, its own detail page — and the alternative is a feed of 337k re-stamps.

    Rows carry what a triage row shows: the feed's own dates and activity kind, plus the
    catalog's description, base score, ransomware and patch flags folded in — so the feed
    and the search results the same list renders are the same shape.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()

    daily = query(
        snapshot,
        f"SELECT {_ACTIVITY_DAY} AS day, count(*) AS n "
        "FROM recent_activity_mart r WHERE r.activity_kind = 'modified' "
        "GROUP BY day ORDER BY day", [])
    # The catalog size the absolute test is a share of, off the one-row KPI mart — the
    # cheapest place it is already counted.
    total = query(snapshot, "SELECT total_cves FROM headline_stats_mart", [])
    anomalies = _anomaly_days([(row["day"], row["n"]) for row in daily],
                              total[0]["total_cves"] if total else None)

    def strand(where, params):
        return query(snapshot, f"""
            SELECT r.cve_id, r.activity_kind, r.published_date, r.last_modified_date,
                   {_ACTIVITY_DAY} AS activity_day,
                   r.base_severity, r.is_kev, r.epss_score, r.attack_vector,
                   -- The effective severity + its provenance travel with the row, not just
                   -- the NVD headline: this endpoint feeds the console's severity chips,
                   -- which filter on the effective reading (issue 158). Without these the
                   -- chips would silently fall back to NVD-only here while the /cves list
                   -- and the KEV worklist (both SELECT *) honoured the wider one.
                   r.effective_base_severity, r.effective_base_score, r.score_provenance,
                   c.base_score, c.description, c.known_ransomware_use, c.has_patch_ref
            FROM recent_activity_mart r
            -- LEFT JOIN: the feed's membership is the mart's, never narrowed by whether the
            -- catalog side resolved. A row without one keeps NULL display fields, which the
            -- console renders as stated absences.
            LEFT JOIN cve_catalog_mart c USING (cve_id)
            WHERE {where}
            ORDER BY {_ACTIVITY_RANKING}
            LIMIT ?
        """, [*params, limit])

    return {
        "anomaly_days": anomalies,
        "anomaly_rule": {"median_factor": _ANOMALY_FACTOR,
                         "catalog_share": _ANOMALY_CATALOG_SHARE},
        "new": strand("r.activity_kind = 'new'", []),
        # The anomaly days reach the query as a parameter, not as an interpolated list:
        # they are data, and data is never spliced into SQL text here.
        "active": strand(
            f"r.activity_kind = 'modified' "
            f"AND {_ACTIVITY_DAY} NOT IN (SELECT unnest(?::DATE[])) "
            # Retrieval, not measurement: the gate reads the effective severity so a
            # re-published CVE its CNA rates CRITICAL is not dropped from the feed merely
            # because NVD has not assessed it yet (issue 158 follow-up).
            f"AND (r.is_kev OR r.effective_base_severity IN ('CRITICAL', 'HIGH') "
            f"OR r.epss_score >= ?)",
            [[row["day"] for row in anomalies], _HIGH_EPSS]),
    }


@router.get("/stats/headline")
def headline_stats(request: Request):
    """The landing-page KPI row as a single JSON object (the mart is one wide row).

    Totals, per-severity buckets (with the explicit unscored bucket), KEV counts — total,
    past-due, and the unpatched backlog the console headlines (issue 146) — patch and
    scored-coverage shares, and the freshness marks; NULL freshness (e.g. no EPSS loaded)
    arrives as JSON null.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()
    rows = query(snapshot, "SELECT * FROM headline_stats_mart", [])
    return rows[0]
