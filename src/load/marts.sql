-- Marts layer for the CVE data warehouse (derived, goal-oriented projections).
-- Each mart is a thin `CREATE OR REPLACE … AS SELECT` projection off the core
-- star, one per analytical goal, cheap to rebuild and extend. The loader renders
-- and executes this file in the SAME transaction as the core star (schema.sql), so
-- the whole warehouse rebuilds atomically.
--
-- Each new mart appends a statement here and its name to MART_VIEWS in run_load.py.
-- {{STORE_DIR}} is available for substitution but marts read the star, not the
-- stores. Marts still to land in later slices:
--   - mart_severity_trends   (severity/volume over time)
--   - mart_vendor_risk       (vendor/product risk ranking)
--   - mart_exploitability    (attack vector + patch/exploit availability)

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
