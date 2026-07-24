-- Marts layer for the CVE data warehouse (derived, goal-oriented projections).
-- Each mart is a thin `CREATE OR REPLACE … AS SELECT` projection off the core
-- star, one per analytical goal, cheap to rebuild and extend. The loader renders
-- and executes this file in the SAME transaction as the core star (schema.sql), so
-- the whole warehouse rebuilds atomically.
--
-- Each new mart appends a statement here and its name to MART_VIEWS in run_load.py.
-- {{STORE_DIR}} is available for substitution but marts read the star, not the
-- stores. {{RECENT_WINDOW_DAYS}} is substituted by build_marts with the trailing-window
-- length (days) for recent_activity_mart (issue 120).

-- severity_trends_mart: severity/volume over time. One row per
-- (publication year, month, headline severity), so volume and severity mix can be
-- charted without re-deriving the date join. Trends on the published date role.
-- Unscored CVEs (no Primary headline) keep a NULL base_severity row so total volume
-- is never silently truncated.
CREATE OR REPLACE TABLE severity_trends_mart AS
SELECT
    d.year,
    d.month,
    f.base_severity,
    count(*)                     AS cve_count,
    round(avg(f.base_score), 2)  AS avg_base_score
FROM cve_fact f
JOIN date_dim d ON f.published_date_key = d.date_key
GROUP BY d.year, d.month, f.base_severity
ORDER BY d.year, d.month, f.base_severity;

-- cvss_methodology_mart: compare CVSS scoring across versions and scorer types.
-- One row per (version x scorer) with coverage and average score composition, so
-- methodology research needs no underlying joins.
CREATE OR REPLACE TABLE cvss_methodology_mart AS
SELECT
    d.cvss_version,
    b.source_type,
    count(*)                              AS score_count,
    count(DISTINCT b.cve_id)             AS cve_count,
    round(avg(d.base_score), 2)          AS avg_base_score,
    round(avg(d.exploitability_score), 2) AS avg_exploitability_score,
    round(avg(d.impact_score), 2)        AS avg_impact_score
FROM cve_cvss_bridge b
JOIN cvss_dim d USING (cvss_key)
GROUP BY d.cvss_version, b.source_type
ORDER BY d.cvss_version, b.source_type;

-- exploitability_mart: cross the headline attack vector with patch/exploit
-- availability so "remotely exploitable, has a public exploit, no patch" cohorts
-- can be sized and triaged. One row per (attack_vector x is_analyzed x
-- has_exploit_ref x has_patch_ref) with volume + average headline score.
-- attack_vector is NULL for CVEs with no Primary CVSS — that cohort is kept, not
-- dropped, so coverage gaps stay visible. is_analyzed flags whether NVD has run
-- its analyst enrichment (Analyzed/Modified): reference tags are only assigned in
-- that phase, so without it an unanalyzed CVE (empty tags) is indistinguishable
-- from an analyzed one that genuinely has no patch/exploit ref.
CREATE OR REPLACE TABLE exploitability_mart AS
SELECT
    attack_vector,
    vuln_status IN ('Analyzed', 'Modified') AS is_analyzed,
    has_exploit_ref,
    has_patch_ref,
    count(*)                    AS cve_count,
    round(avg(base_score), 2)   AS avg_base_score
FROM cve_fact
GROUP BY attack_vector, is_analyzed, has_exploit_ref, has_patch_ref
ORDER BY attack_vector, is_analyzed, has_exploit_ref, has_patch_ref;

-- vendor_risk_mart: rank vendors/products by vulnerability breadth and severity.
-- One row per (vendor, product) over cve_cpe_bridge -> cpe_dim -> cve_fact, carrying
-- the dictionary title/deprecation, distinct affected-CVE count, and severity from the
-- headline CVSS (NULL headline scores drop out of avg/max automatically). ranged_cve_count
-- counts the CVEs that pin an affected-version window (the 004 enrichment), so the mart is
-- richer where version ranges are present; products with no headline score still rank by
-- cve_count. is_deprecated is bool_or so a product flagged deprecated for any version surfaces.
CREATE OR REPLACE TABLE vendor_risk_mart AS
SELECT
    d.vendor,
    d.product,
    any_value(d.cpe_title)                      AS cpe_title,
    bool_or(d.is_deprecated)                     AS is_deprecated,
    count(DISTINCT b.cve_id)                     AS cve_count,
    round(avg(f.base_score), 2)                  AS avg_base_score,
    max(f.base_score)                            AS max_base_score,
    count(DISTINCT CASE
        WHEN b.version_start_including IS NOT NULL
          OR b.version_start_excluding IS NOT NULL
          OR b.version_end_including IS NOT NULL
          OR b.version_end_excluding IS NOT NULL
        THEN b.cve_id END)                       AS ranged_cve_count
FROM cve_cpe_bridge b
JOIN cpe_dim d USING (cpe_key)
LEFT JOIN cve_fact f USING (cve_id)
GROUP BY d.vendor, d.product
ORDER BY cve_count DESC, max_base_score DESC NULLS LAST, d.vendor, d.product;

-- weakness_mart: the weakness-class (CWE) mart for AppSec engineers and threat-intel
-- analysts. One row per (cwe_id, publication year) over cve_cwe_bridge -> cve_fact ->
-- date_dim, joined to the enriched cwe_dim for the human-readable name/abstraction.
-- Measures: distinct CVE count, avg/max headline base_score, KEV share, average EPSS,
-- and exploit-reference share. A CVE with no Primary CVSS / KEV / EPSS still contributes
-- to cve_count (its NULL score simply drops out of avg/max), and a cwe_id absent from the
-- MITRE catalog (e.g. NVD-CWE-noinfo) still appears with a NULL cwe_name — so coverage
-- gaps stay visible rather than being silently truncated.
--
-- This is a GOLD-tier mart: it reads is_kev/epss_score off cve_fact and cwe_name off
-- cwe_dim, both of which exist only in the silver-reading star. The distinct (cwe_id,
-- cve_id) CTE collapses a CVE that maps the same cwe_id as both Primary and Secondary to a
-- single contribution, so no measure double-counts on the (cwe_id, year) grain.
CREATE OR REPLACE TABLE weakness_mart AS
WITH weakness_cve AS (
    SELECT DISTINCT
        b.cwe_id,
        f.cve_id,
        d.year,
        f.base_score,
        f.is_kev,
        f.epss_score,
        f.has_exploit_ref
    FROM cve_cwe_bridge b
    JOIN cve_fact f USING (cve_id)
    JOIN date_dim d ON f.published_date_key = d.date_key
)
SELECT
    wc.cwe_id,
    w.cwe_name,
    w.abstraction,
    wc.year,
    count(*)                                                     AS cve_count,
    round(avg(wc.base_score), 2)                                 AS avg_base_score,
    max(wc.base_score)                                           AS max_base_score,
    round(avg(CASE WHEN wc.is_kev THEN 1.0 ELSE 0.0 END), 4)     AS kev_share,
    round(avg(wc.epss_score), 4)                                 AS avg_epss_score,
    round(avg(CASE WHEN wc.has_exploit_ref THEN 1.0 ELSE 0.0 END), 4) AS exploit_ref_share
FROM weakness_cve wc
LEFT JOIN cwe_dim w USING (cwe_id)
GROUP BY wc.cwe_id, w.cwe_name, w.abstraction, wc.year
ORDER BY wc.year, cve_count DESC, wc.cwe_id;

-- remediation_mart: the patch-backlog-over-time mart for vulnerability management and
-- GRC/risk. One row per (published year, month, base_severity, has_patch_ref,
-- has_vendor_advisory) over cve_fact -> date_dim, carrying volume + average severity so
-- the remediation cohort mix can be trended without re-deriving the date/reference joins.
-- Unscored CVEs keep a NULL base_severity row (their NULL score drops out of avg) so total
-- volume is never silently truncated.
--
-- kev_overdue_no_patch is the urgent regulatory-deadline backlog measure: within each
-- cohort, the count of CVEs that are in KEV, PAST their CISA due date, and carry no patch
-- reference. "Past due" is evaluated against CURRENT_DATE, so the measure reflects the
-- overdue backlog as of the rebuild (a CVE not yet due, or since patched, drops out). It is
-- nonzero only in has_patch_ref = FALSE cohorts (a CVE with a patch reference is excluded by
-- construction); summing it across the mart sizes the whole overdue-no-patch cohort, and
-- grouping by (year, month) trends it monthly.
--
-- This is a GOLD-tier mart: is_kev / kev_due_date exist only on the silver-reading star.
CREATE OR REPLACE TABLE remediation_mart AS
SELECT
    d.year,
    d.month,
    f.base_severity,
    f.has_patch_ref,
    f.has_vendor_advisory,
    count(*)                    AS cve_count,
    round(avg(f.base_score), 2) AS avg_base_score,
    count(*) FILTER (
        WHERE f.is_kev
          AND f.kev_due_date < CURRENT_DATE
          AND NOT f.has_patch_ref
    )                           AS kev_overdue_no_patch
FROM cve_fact f
JOIN date_dim d ON f.published_date_key = d.date_key
GROUP BY d.year, d.month, f.base_severity, f.has_patch_ref, f.has_vendor_advisory
ORDER BY d.year, d.month, f.base_severity NULLS FIRST, f.has_patch_ref, f.has_vendor_advisory;

-- cve_catalog_mart: the wide, one-row-per-CVE serving table that powers the frontend's
-- search / list / detail pages without re-joining the star at request time. It carries
-- cve_fact's severity/vector/flags/counts and the folded-in KEV/EPSS signals verbatim,
-- plus a primary CWE (id + readable name) and the KEV descriptive text for the detail page.
--
-- The publication date is carried BOTH ways (issue 147): published_date_key stays for
-- range filtering (a year is a cheap integer BETWEEN), and published_date resolves it to a
-- real DATE beside it so no consumer re-derives the string by slicing the YYYYMMDD integer.
-- Producing it here rather than in the API serializer is what keeps the JSON API and the
-- Parquet bundle consistent -- both read this one column -- and matches the DATE columns
-- recent_activity_mart / kev_deadline_mart already expose.
--
-- Multi-valued fields render as chips without a join via two DuckDB LIST columns (reusing
-- the tags-as-LIST idiom): cwe_ids (all of a CVE's CWE ids, sorted) and top_vendors (the
-- distinct affected vendors via cve_cpe_bridge -> cpe_dim, ordered by affected-CPE count so
-- the most-present vendor leads). A CVE with no CWE / no CPE gets an EMPTY list (not NULL,
-- not dropped) via COALESCE, so every cve_fact row appears exactly once.
--
-- This is a GOLD-tier mart: is_kev/epss and the enriched cwe_dim/kev_dim it reads exist
-- only on the silver-reading star.
CREATE OR REPLACE TABLE cve_catalog_mart AS
WITH cwe_agg AS (
    SELECT cve_id, list(DISTINCT cwe_id ORDER BY cwe_id) AS cwe_ids
    FROM cve_cwe_bridge
    GROUP BY cve_id
),
primary_cwe AS (
    -- One primary CWE per CVE; min() is a deterministic tiebreak in the rare multi-Primary case.
    SELECT cve_id, min(cwe_id) AS primary_cwe_id
    FROM cve_cwe_bridge
    WHERE cwe_type = 'Primary'
    GROUP BY cve_id
),
vendor_agg AS (
    SELECT cve_id, list(vendor ORDER BY n DESC, vendor) AS top_vendors
    FROM (
        SELECT b.cve_id, d.vendor, count(*) AS n
        FROM cve_cpe_bridge b
        JOIN cpe_dim d USING (cpe_key)
        GROUP BY b.cve_id, d.vendor
    )
    GROUP BY cve_id
)
SELECT
    f.cve_id,
    f.published_date_key,
    pub.full_date AS published_date,
    f.vuln_status,
    f.is_rejected,
    f.description,
    f.base_score,
    f.base_severity,
    f.attack_vector,
    f.attack_complexity,
    f.privileges_required,
    f.user_interaction,
    f.product_count,
    f.cwe_count,
    f.reference_count,
    f.has_patch_ref,
    f.has_exploit_ref,
    f.has_vendor_advisory,
    f.is_kev,
    f.kev_date_added,
    f.kev_due_date,
    f.known_ransomware_use,
    f.epss_score,
    f.epss_percentile,
    f.epss_score_date,
    -- The CNA/vendor score beside NVD's, plus the three-way provenance (issue 158), so the
    -- detail pane can say "NVD has not scored this; Patchstack rates it HIGH" instead of
    -- printing an em dash that reads as "harmless".
    f.secondary_base_score,
    f.secondary_base_severity,
    f.secondary_cvss_version,
    f.secondary_source_identifier,
    f.secondary_scorer_count,
    f.score_provenance,
    -- What the /cves severity filter and the console's chips read: NVD's rating where it
    -- exists, the CNA's where it does not. The aggregate marts deliberately do NOT use
    -- these -- see the note on cve_fact in schema_silver.sql.
    f.effective_base_severity,
    f.effective_base_score,
    pc.primary_cwe_id,
    cw.cwe_name          AS primary_cwe_name,
    k.vulnerability_name AS kev_vulnerability_name,
    k.short_description  AS kev_short_description,
    k.required_action    AS kev_required_action,
    COALESCE(ca.cwe_ids, []::VARCHAR[])     AS cwe_ids,
    COALESCE(va.top_vendors, []::VARCHAR[]) AS top_vendors
FROM cve_fact f
-- LEFT JOIN (not inner) purely to resolve the published date: a row whose published_date_key
-- has no date_dim match keeps a NULL published_date and stays in the mart, so the one-row-
-- per-cve_fact-row grain is never narrowed by the date lookup.
LEFT JOIN date_dim pub ON f.published_date_key = pub.date_key
LEFT JOIN cwe_agg ca USING (cve_id)
LEFT JOIN primary_cwe pc USING (cve_id)
LEFT JOIN cwe_dim cw ON pc.primary_cwe_id = cw.cwe_id
LEFT JOIN vendor_agg va USING (cve_id)
LEFT JOIN kev_dim k USING (cve_id)
ORDER BY f.cve_id;

-- product_lookup_mart (issue 118): the "is my version of product X affected?" serving
-- table. One row per (vendor, product, cve_id, version window) over cve_cpe_bridge ->
-- cpe_dim -> cve_fact, so a lookup by product needs no star join at request time. The four
-- version-window bounds are carried VERBATIM from the bridge (NULL when the match pins a
-- single version — null-not-sentinel); "is version X affected" is evaluated at query time,
-- not baked into the mart. The exact pinned CPE `version` token is carried too, so a
-- product affected at two pinned versions (both with all-NULL range bounds) stays two
-- distinct grain rows rather than colliding. Each row also carries the dictionary title and
-- the folded-in headline severity/score + KEV/EPSS signals + patch flag off cve_fact. A
-- product row whose CVE has no headline CVSS / KEV / EPSS keeps NULL/FALSE signals (never
-- dropped). CVEs with no CPE (e.g. the ~58% with no affected-product data) are inherently
-- absent — the grain is product-scoped by construction.
--
-- This is a GOLD-tier mart: is_kev/epss_score are folded onto cve_fact only on the
-- silver-reading star.
CREATE OR REPLACE TABLE product_lookup_mart AS
SELECT
    d.vendor,
    d.product,
    d.version,
    b.cve_id,
    d.cpe_title,
    b.version_start_including,
    b.version_start_excluding,
    b.version_end_including,
    b.version_end_excluding,
    f.base_score,
    f.base_severity,
    -- Retrieval reads the effective score (NVD's, else the CNA's) so a filter cannot
    -- hide a CVE nobody at NIST has got to yet; score_provenance says which it is.
    f.effective_base_severity,
    f.effective_base_score,
    f.score_provenance,
    f.is_kev,
    f.epss_score,
    f.has_patch_ref,
    pub.year AS published_year
FROM cve_cpe_bridge b
JOIN cpe_dim d USING (cpe_key)
JOIN cve_fact f USING (cve_id)
JOIN date_dim pub ON f.published_date_key = pub.date_key
ORDER BY d.vendor, d.product, b.cve_id;

-- product_index_mart (issue 138): the product-suggestions index. One row per distinct
-- (vendor, product) appearing in product_lookup_mart, with cve_count / kev_cve_count for
-- autocomplete ranking. Deliberately a mart (not request-time SQL): the suggest endpoint
-- fires at keystroke cadence, and scanning + DISTINCT-ing the multi-million-row lookup
-- mart per keystroke would queue behind every other endpoint on the shared read-only
-- handle. Counts are of DISTINCT CVEs (a product affected at two pinned versions of the
-- same CVE counts once); kev_cve_count is 0 for a product with no KEV CVEs — a real count
-- of an empty cohort, not missing data.
--
-- This is a GOLD-tier mart: it projects product_lookup_mart, which is silver-star-only.
CREATE OR REPLACE TABLE product_index_mart AS
SELECT
    vendor,
    product,
    count(DISTINCT cve_id)                              AS cve_count,
    count(DISTINCT cve_id) FILTER (WHERE is_kev)        AS kev_cve_count
FROM product_lookup_mart
GROUP BY vendor, product
ORDER BY vendor, product;

-- kev_deadline_mart (issue 119): the vulnerability manager's daily remediation worklist.
-- One row per KEV CVE (the cve_fact rows with is_kev), carrying the CISA dates plus
-- days_until_due and is_overdue computed against CURRENT_DATE AT REBUILD TIME (consistent
-- with remediation_mart's kev_overdue measure; the manifest build timestamp tells consumers
-- "as of when"). Also carries ransomware use, headline severity/score, EPSS, patch
-- availability, and the KEV descriptive text (from kev_dim) for the worklist row. A KEV CVE
-- with no due date keeps NULL days_until_due / is_overdue (null-not-sentinel); with the KEV
-- catalog empty this mart is simply empty.
--
-- epss_band (issue 146) buckets the EPSS probability into four near-equal ORDINAL bands cut
-- at 0.90 / 0.50 / 0.10 — 3 (top) down to 0 — because the raw probability ranks nothing at
-- the top of this worklist: ~180 KEV CVEs share a score of 1.000. It is built here rather
-- than derived per request because it is time-invariant (a score and its band change
-- together, at rebuild), and it is a NUMBER rather than a label so `ORDER BY epss_band DESC`
-- IS the ranking: the boundaries live here once, the words for them live in the frontend
-- once, and neither layer restates the other. A KEV CVE with no EPSS keeps a NULL band —
-- unscored is not "the lowest band".
--
-- The mart's own order mirrors the serve layer's ranking (issue 146: ransomware first —
-- the binary "weaponized now" signal — then band, then score), so a consumer reading the
-- Parquet directly sees the same worklist the API serves.
--
-- This is a GOLD-tier mart: is_kev / kev_due_date / kev_dim exist only on the silver star.
CREATE OR REPLACE TABLE kev_deadline_mart AS
SELECT
    f.cve_id,
    f.kev_date_added,
    f.kev_due_date,
    (f.kev_due_date - CURRENT_DATE)::INTEGER AS days_until_due,
    f.kev_due_date < CURRENT_DATE            AS is_overdue,
    f.known_ransomware_use,
    f.base_severity,
    f.base_score,
    -- Retrieval reads the effective score (NVD's, else the CNA's) so a filter cannot
    -- hide a CVE nobody at NIST has got to yet; score_provenance says which it is.
    f.effective_base_severity,
    f.effective_base_score,
    f.score_provenance,
    f.epss_score,
    CASE WHEN f.epss_score IS NULL THEN NULL
         WHEN f.epss_score >= 0.90 THEN 3
         WHEN f.epss_score >= 0.50 THEN 2
         WHEN f.epss_score >= 0.10 THEN 1
         ELSE 0 END::INTEGER                 AS epss_band,
    f.has_patch_ref,
    k.vulnerability_name,
    k.short_description,
    k.required_action
FROM cve_fact f
LEFT JOIN kev_dim k USING (cve_id)
WHERE f.is_kev
ORDER BY f.known_ransomware_use DESC NULLS LAST,
         epss_band DESC NULLS LAST,
         f.base_score DESC NULLS LAST,
         f.cve_id;

-- recent_activity_mart (issue 120): the homepage "what's new and dangerous" feed. One row
-- per CVE whose published OR last-modified date falls in a trailing window (default 30 days),
-- evaluated vs CURRENT_DATE AT REBUILD TIME, so the hot path never date-filters the full
-- catalog. The window length is a SUBSTITUTABLE CONSTANT: {{RECENT_WINDOW_DAYS}} is rendered
-- by build_marts (default RECENT_ACTIVITY_WINDOW_DAYS). activity_kind distinguishes a newly
-- published CVE ('new', published inside the window) from a modified-only one ('modified',
-- published before the window but re-modified inside it). Carries the headline severity /
-- attack vector and the KEV/EPSS signals; a CVE with none keeps NULL/FALSE (coverage gap
-- stays visible). DATE - INTEGER subtracts days in DuckDB, giving the window's lower bound.
--
-- This is a GOLD-tier mart: is_kev/epss are folded onto cve_fact only on the silver star.
CREATE OR REPLACE TABLE recent_activity_mart AS
SELECT
    f.cve_id,
    CASE WHEN pub.full_date >= CURRENT_DATE - {{RECENT_WINDOW_DAYS}}
         THEN 'new' ELSE 'modified' END AS activity_kind,
    pub.full_date AS published_date,
    lm.full_date  AS last_modified_date,
    f.base_severity,
    -- Retrieval reads the effective score (NVD's, else the CNA's) so a filter cannot
    -- hide a CVE nobody at NIST has got to yet; score_provenance says which it is.
    f.effective_base_severity,
    f.effective_base_score,
    f.score_provenance,
    f.attack_vector,
    f.is_kev,
    f.epss_score
FROM cve_fact f
-- LEFT JOINs (not inner) so the published-OR-modified window is honoured literally: a CVE
-- is kept when EITHER date lands in the window, even if the other date key does not resolve.
LEFT JOIN date_dim pub ON f.published_date_key = pub.date_key
LEFT JOIN date_dim lm ON f.last_modified_date_key = lm.date_key
WHERE pub.full_date >= CURRENT_DATE - {{RECENT_WINDOW_DAYS}}
   OR lm.full_date  >= CURRENT_DATE - {{RECENT_WINDOW_DAYS}}
ORDER BY greatest(pub.full_date, COALESCE(lm.full_date, pub.full_date)) DESC, f.cve_id;

-- headline_stats_mart (issue 121): the landing-page KPI cards + a user-visible freshness
-- indicator, as a SINGLE wide row (an ungrouped aggregate over cve_fact) so no request ever
-- scans the catalog. Per-severity-bucket counts include an explicit unscored bucket (NULL
-- base_severity — a CVE with no Primary CVSS) so coverage gaps stay visible; the named +
-- unscored buckets reconcile with total_cves for the fixtures. Shares are computed
-- null-safely: patch_reference_share over all CVEs, scored_coverage_share = scored / total.
-- Freshness marks are the max published date and the EPSS snapshot's score date (NULL when
-- no EPSS is loaded — null-not-sentinel). kev_overdue_count mirrors the KEV overdue notion
-- (in KEV, past the CISA due date as of CURRENT_DATE).
--
-- kev_unpatched_count (issue 146) is the KEV backlog that can actually move: KEV CVEs with
-- no patch reference. It exists because "KEV overdue" is true for 99.6% of the real catalog
-- and so headlines nothing; overdue stays here as per-row context, only the promotion
-- changed. `NOT has_patch_ref` counts only CVEs KNOWN to lack one — a NULL flag is unknown,
-- never an accusation — and the measure is a proxy (absence of a *reference*), which the
-- KPI's label owns.
--
-- This is a GOLD-tier mart: the KEV/EPSS signals it counts exist only on the silver star.
CREATE OR REPLACE TABLE headline_stats_mart AS
SELECT
    count(*)                                                            AS total_cves,
    count(*) FILTER (WHERE f.base_severity = 'CRITICAL')               AS critical_count,
    count(*) FILTER (WHERE f.base_severity = 'HIGH')                   AS high_count,
    count(*) FILTER (WHERE f.base_severity = 'MEDIUM')                 AS medium_count,
    count(*) FILTER (WHERE f.base_severity = 'LOW')                    AS low_count,
    count(*) FILTER (WHERE f.base_severity IS NULL)                    AS unscored_count,
    -- Issue 158 splits the unscored bucket into the two very different things it was
    -- conflating. These two RECONCILE with unscored_count above (every headline-less CVE is
    -- exactly one of them), so the existing bucket keeps its meaning and its value -- no
    -- published KPI shifts -- while the console gains the honest breakdown.
    count(*) FILTER (WHERE f.score_provenance = 'SECONDARY_ONLY')      AS secondary_only_count,
    count(*) FILTER (WHERE f.score_provenance = 'NONE')                AS no_score_anywhere_count,
    count(*) FILTER (WHERE f.is_kev)                                   AS kev_count,
    count(*) FILTER (WHERE f.is_kev AND f.kev_due_date < CURRENT_DATE) AS kev_overdue_count,
    count(*) FILTER (WHERE f.is_kev AND NOT f.has_patch_ref)           AS kev_unpatched_count,
    round(avg(CASE WHEN f.has_patch_ref THEN 1.0 ELSE 0.0 END), 4)     AS patch_reference_share,
    round(count(f.base_score)::DOUBLE / count(*), 4)                   AS scored_coverage_share,
    max(pub.full_date)                                                 AS max_published_date,
    max(f.epss_score_date)                                             AS epss_score_date
FROM cve_fact f
-- LEFT JOIN (not inner) so total_cves and every count aggregate over ALL cve_fact rows —
-- the join exists only to resolve the max_published_date freshness mark. A row whose
-- published_date_key does not resolve still counts (reconciliation with cve_fact holds).
LEFT JOIN date_dim pub ON f.published_date_key = pub.date_key;
