-- Marts layer for the CVE data warehouse (derived, goal-oriented projections).
-- Each mart is a thin `CREATE OR REPLACE … AS SELECT` projection off the core
-- star, one per analytical goal, cheap to rebuild and extend. The loader renders
-- and executes this file in the SAME transaction as the core star (schema.sql), so
-- the whole warehouse rebuilds atomically.
--
-- Each new mart appends a statement here and its name to MART_VIEWS in run_load.py.
-- {{STORE_DIR}} is available for substitution but marts read the star, not the
-- stores.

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
    pc.primary_cwe_id,
    cw.cwe_name          AS primary_cwe_name,
    k.vulnerability_name AS kev_vulnerability_name,
    k.short_description  AS kev_short_description,
    k.required_action    AS kev_required_action,
    COALESCE(ca.cwe_ids, []::VARCHAR[])     AS cwe_ids,
    COALESCE(va.top_vendors, []::VARCHAR[]) AS top_vendors
FROM cve_fact f
LEFT JOIN cwe_agg ca USING (cve_id)
LEFT JOIN primary_cwe pc USING (cve_id)
LEFT JOIN cwe_dim cw ON pc.primary_cwe_id = cw.cwe_id
LEFT JOIN vendor_agg va USING (cve_id)
LEFT JOIN kev_dim k USING (cve_id)
ORDER BY f.cve_id;
