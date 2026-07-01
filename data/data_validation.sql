-- First cd into the data/ folder then get a duckdb terminal with:
-- duckdb warehouse.duckdb   OR run the entire validation script with:
--  duckdb warehouse.duckdb -c ".read data_validation.sql"


-- View database size info
PRAGMA database_size;

-- List all schemas
SELECT * FROM information_schema.schemata;

SELECT '====== Available tables =====' AS info;
SHOW TABLES;

--List columns
SELECT '===== cve_fact table summary =====' AS info;
DESCRIBE cve_fact;

SELECT '===== date_dim table summary =====' AS info;
DESCRIBE date_dim;

SELECT '===== cpe_dim table summary =====' AS info;
DESCRIBE cpe_dim;

SELECT '===== cve_cpe_bridge table summary =====' AS info;
DESCRIBE cve_cpe_bridge;

SELECT '===== cvss_dim table summary =====' AS info;
DESCRIBE cvss_dim;

SELECT '===== cve_cvss_bridge table summary =====' AS info;
DESCRIBE cve_cvss_bridge;

SELECT '===== cwe_dim table summary =====' AS info;
DESCRIBE cwe_dim;

-- kev_dim (issue 001): KEV descriptive text keyed by cve_id. The scalar KEV signals
-- (is_kev, kev_date_added, kev_due_date, known_ransomware_use) live on cve_fact above.
SELECT '===== kev_dim table summary =====' AS info;
DESCRIBE kev_dim;

SELECT '===== cve_cwe_bridge table summary =====' AS info;
DESCRIBE cve_cwe_bridge;

SELECT '===== cve_reference_bridge table summary =====' AS info;
DESCRIBE cve_reference_bridge;

SELECT '===== cvss_methodology_mart summary =====' AS info;
DESCRIBE cvss_methodology_mart;

SELECT '===== exploitability_mart summary =====' AS info;
DESCRIBE exploitability_mart;

SELECT '===== severity_trends_mart summary =====' AS info;
DESCRIBE severity_trends_mart;

SELECT '===== vendor_risk_mart summary =====' AS info;
DESCRIBE vendor_risk_mart;

SELECT '===== weakness_mart summary =====' AS info;
DESCRIBE weakness_mart;

SELECT '===== remediation_mart summary =====' AS info;
DESCRIBE remediation_mart;

SELECT '===== cve_catalog_mart summary =====' AS info;
DESCRIBE cve_catalog_mart;



-- View all tables with their record count at once
SELECT 'cve_fact' AS table_name, COUNT(*) AS record_count FROM cve_fact
UNION ALL
SELECT 'cpe_dim', COUNT(*) FROM cpe_dim
UNION ALL
SELECT 'cve_cpe_bridge', COUNT(*) FROM cve_cpe_bridge
UNION ALL
SELECT 'cvss_dim', COUNT(*) FROM cvss_dim
UNION ALL
SELECT 'cve_cvss_bridge', COUNT(*) FROM cve_cvss_bridge
UNION ALL
SELECT 'cwe_dim', COUNT(*) FROM cwe_dim
UNION ALL
SELECT 'kev_dim', COUNT(*) FROM kev_dim
UNION ALL
SELECT 'cve_cwe_bridge', COUNT(*) FROM cve_cwe_bridge
UNION ALL
SELECT 'date_dim', COUNT(*) FROM date_dim
UNION ALL
SELECT 'cve_reference_bridge', COUNT(*) FROM cve_reference_bridge
UNION ALL
SELECT 'cvss_methodology_mart', COUNT(*) FROM cvss_methodology_mart
UNION ALL
SELECT 'exploitability_mart', COUNT(*) FROM exploitability_mart
UNION ALL
SELECT 'severity_trends_mart', COUNT(*) FROM severity_trends_mart
UNION ALL
SELECT 'vendor_risk_mart', COUNT(*) FROM vendor_risk_mart
UNION ALL
SELECT 'weakness_mart', COUNT(*) FROM weakness_mart
UNION ALL
SELECT 'remediation_mart', COUNT(*) FROM remediation_mart
UNION ALL
SELECT 'cve_catalog_mart', COUNT(*) FROM cve_catalog_mart;



-- Test the info in a table - do for different tables
SELECT '=== cve_fact Sample ===' AS info;
SELECT * FROM cve_fact
LIMIT 10;

SELECT '=== cpe_dim Sample ===' AS info;
SELECT * FROM cpe_dim
LIMIT 10;

SELECT '=== cve_cpe_bridge Sample ===' AS info;
SELECT * FROM cve_cpe_bridge
LIMIT 10;

SELECT '=== cvss_dim Sample ===' AS info;
SELECT * FROM cvss_dim
LIMIT 10;

SELECT '=== cve_cvss_bridge Sample ===' AS info;
SELECT * FROM cve_cvss_bridge
LIMIT 10;

SELECT '=== cwe_dim Sample ===' AS info;
SELECT * FROM cwe_dim
LIMIT 10;

-- cwe_dim enrichment (issue 003): human-readable name/abstraction from the MITRE catalog.
-- Bridge cwe_ids absent from the catalog (e.g. NVD-CWE-noinfo) keep NULL attributes.
SELECT '=== cwe_dim enrichment Sample ===' AS info;
SELECT cwe_id, cwe_name, abstraction
FROM cwe_dim
WHERE cwe_name IS NOT NULL
LIMIT 10;

SELECT '=== kev_dim Sample ===' AS info;
SELECT * FROM kev_dim
LIMIT 10;

-- KEV signals folded onto cve_fact: the known-exploited CVEs with their CISA dates.
SELECT '=== cve_fact KEV signals Sample ===' AS info;
SELECT cve_id, is_kev, kev_date_added, kev_due_date, known_ransomware_use
FROM cve_fact
WHERE is_kev
LIMIT 10;

-- EPSS signals folded onto cve_fact (issue 002): highest exploit-probability CVEs first.
SELECT '=== cve_fact EPSS signals Sample ===' AS info;
SELECT cve_id, epss_score, epss_percentile, epss_score_date
FROM cve_fact
WHERE epss_score IS NOT NULL
ORDER BY epss_score DESC
LIMIT 10;

SELECT '=== cve_cwe_bridge Sample ===' AS info;
SELECT * FROM cve_cwe_bridge
LIMIT 10;

SELECT '=== date_dim Sample ===' AS info;
SELECT * FROM date_dim
LIMIT 10;

SELECT '=== cve_reference_bridge Sample ===' AS info;
SELECT * FROM cve_reference_bridge
LIMIT 10;

SELECT '=== cvss_methodology_mart Sample ===' AS info;
SELECT * FROM cvss_methodology_mart
LIMIT 10;

SELECT '=== exploitability_mart Sample ===' AS info;
SELECT * FROM exploitability_mart
LIMIT 10;

SELECT '=== severity_trends_mart Sample ===' AS info;
SELECT * FROM severity_trends_mart
LIMIT 10;

SELECT '=== vendor_risk_mart Sample ===' AS info;
SELECT * FROM vendor_risk_mart
LIMIT 10;

-- weakness_mart: per (cwe_id, year), most-prevalent weakness classes first, with the
-- readable CWE name and the KEV/EPSS/exploit-reference exposure measures.
SELECT '=== weakness_mart Sample ===' AS info;
SELECT * FROM weakness_mart
ORDER BY cve_count DESC, year DESC
LIMIT 10;

-- remediation_mart: patch-backlog cohorts over time. Ordered to surface the urgent
-- overdue-known-exploited-no-patch backlog first, then the largest cohorts.
SELECT '=== remediation_mart Sample ===' AS info;
SELECT * FROM remediation_mart
ORDER BY kev_overdue_no_patch DESC, cve_count DESC, year DESC, month DESC
LIMIT 10;

-- cve_catalog_mart: the wide one-row-per-CVE serving table (search/list/detail). Sampled
-- most-severe first; cwe_ids / top_vendors are LIST columns rendered as chips by the UI.
SELECT '=== cve_catalog_mart Sample ===' AS info;
SELECT * FROM cve_catalog_mart
ORDER BY base_score DESC NULLS LAST, cve_id
LIMIT 10;
