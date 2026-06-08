-- Marts layer for the CVE data warehouse (derived, goal-oriented projections).
-- Each mart is a thin `CREATE OR REPLACE … AS SELECT` projection off the core
-- star, one per analytical goal, cheap to rebuild and extend. The loader renders
-- and executes this file in the SAME transaction as the core star (schema.sql), so
-- the whole warehouse rebuilds atomically.
--
-- Each new mart appends a statement here and its name to MART_VIEWS in run_load.py.
-- {{STORE_DIR}} is available for substitution but marts read the star, not the
-- stores.

-- mart_severity_trends: severity/volume over time. One row per
-- (publication year, month, headline severity), so volume and severity mix can be
-- charted without re-deriving the date join. Trends on the published date role.
-- Unscored CVEs (no Primary headline) keep a NULL base_severity row so total volume
-- is never silently truncated.
CREATE OR REPLACE TABLE mart_severity_trends AS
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

-- mart_cvss_methodology: compare CVSS scoring across versions and scorer types.
-- One row per (version x scorer) with coverage and average score composition, so
-- methodology research needs no underlying joins.
CREATE OR REPLACE TABLE mart_cvss_methodology AS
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

-- mart_exploitability: cross the headline attack vector with patch/exploit
-- availability so "remotely exploitable, has a public exploit, no patch" cohorts
-- can be sized and triaged. One row per (attack_vector x is_analyzed x
-- has_exploit_ref x has_patch_ref) with volume + average headline score.
-- attack_vector is NULL for CVEs with no Primary CVSS — that cohort is kept, not
-- dropped, so coverage gaps stay visible. is_analyzed flags whether NVD has run
-- its analyst enrichment (Analyzed/Modified): reference tags are only assigned in
-- that phase, so without it an unanalyzed CVE (empty tags) is indistinguishable
-- from an analyzed one that genuinely has no patch/exploit ref.
CREATE OR REPLACE TABLE mart_exploitability AS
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

-- mart_vendor_risk: rank vendors/products by vulnerability breadth and severity.
-- One row per (vendor, product) over cve_cpe_bridge -> cpe_dim -> cve_fact, carrying
-- the dictionary title/deprecation, distinct affected-CVE count, and severity from the
-- headline CVSS (NULL headline scores drop out of avg/max automatically). ranged_cve_count
-- counts the CVEs that pin an affected-version window (the 004 enrichment), so the mart is
-- richer where version ranges are present; products with no headline score still rank by
-- cve_count. is_deprecated is bool_or so a product flagged deprecated for any version surfaces.
CREATE OR REPLACE TABLE mart_vendor_risk AS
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
