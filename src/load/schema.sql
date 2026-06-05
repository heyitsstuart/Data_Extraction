-- Core star-schema build for the CVE data warehouse (source-of-truth layer).
-- All transformation is declarative SQL; DuckDB reads the JSON stores natively.
-- {{STORE_DIR}} is substituted by the loader with the forward-slash path to
-- data/processed. The loader wraps every statement (star + marts) in a single
-- transaction so a mid-build failure rolls back to the prior good warehouse.
--
-- Naming uses the suffix convention `*_fact` / `*_dim` / `*_bridge` (snake_case).
-- This slice builds the spine entirely from data already in the JSON stores:
-- enrichments owned by later slices (multi-version CVSS, version ranges, ref
-- tags/source, status/source, first_ingested, CPE titles, cwe_type) are absent.

-- date_dim: one row per calendar day, generated gap-free across the full span of
-- published/last_modified so time-series queries never skip an empty period.
-- Role-played by the published and last_modified date keys on cve_fact.
CREATE OR REPLACE TABLE date_dim AS
WITH bounds AS (
    SELECT min(d) AS min_d, max(d) AS max_d
    FROM (
        SELECT CAST(published AS TIMESTAMP)::DATE AS d
        FROM read_json_auto('{{STORE_DIR}}/cve_store.json')
        UNION ALL
        SELECT CAST(last_modified AS TIMESTAMP)::DATE
        FROM read_json_auto('{{STORE_DIR}}/cve_store.json')
        WHERE last_modified IS NOT NULL
    )
),
days AS (
    SELECT CAST(unnest(generate_series(min_d, max_d, INTERVAL 1 DAY)) AS DATE) AS full_date
    FROM bounds
)
SELECT
    CAST(strftime(full_date, '%Y%m%d') AS INTEGER) AS date_key,
    full_date,
    year(full_date)                                 AS year,
    quarter(full_date)                              AS quarter,
    month(full_date)                                AS month,
    monthname(full_date)                            AS month_name,
    day(full_date)                                  AS day,
    dayofweek(full_date)                            AS day_of_week,
    dayofweek(full_date) IN (0, 6)                  AS is_weekend
FROM days;

-- cpe_dim: deduped affected products, keyed by a deterministic md5 hash of the
-- eight CPE identity fields so each bridge can recompute the key independently.
-- (cpe_title / is_deprecated from the NVD CPE dictionary are added in a later slice.)
CREATE OR REPLACE TABLE cpe_dim AS
SELECT DISTINCT
    md5(concat_ws('|~|', part, vendor, product, version, "update",
                  edition, target_software, target_hardware)) AS cpe_key,
    part, vendor, product, version, "update",
    edition, target_software, target_hardware
FROM read_json_auto('{{STORE_DIR}}/cpe_store.json');

-- cve_cpe_bridge: many-to-many link between CVEs and products.
-- (version-window fields + is_vulnerable are added in a later slice.)
CREATE OR REPLACE TABLE cve_cpe_bridge AS
SELECT DISTINCT
    cve_id,
    md5(concat_ws('|~|', part, vendor, product, version, "update",
                  edition, target_software, target_hardware)) AS cpe_key
FROM read_json_auto('{{STORE_DIR}}/cpe_store.json');

-- cve_cwe_bridge: explode the per-CVE cwe[] array into link rows.
-- (cwe_type is added in a later slice; cwe stays a bare id array for now.)
CREATE OR REPLACE TABLE cve_cwe_bridge AS
SELECT DISTINCT cve_id, cwe_id
FROM (
    SELECT cve_id, unnest(cwe) AS cwe_id
    FROM read_json_auto('{{STORE_DIR}}/cve_store.json')
    WHERE cwe IS NOT NULL AND len(cwe) > 0
);

-- cwe_dim: distinct CWE identifiers, natural-keyed by the CWE id string.
CREATE OR REPLACE TABLE cwe_dim AS SELECT DISTINCT cwe_id FROM cve_cwe_bridge;

-- cve_reference_bridge: explode the per-CVE references[] array into link rows.
-- This slice carries the url only; source + tags LIST are added in a later slice.
CREATE OR REPLACE TABLE cve_reference_bridge AS
SELECT DISTINCT cve_id, url
FROM (
    SELECT cve_id, unnest("references") AS url
    FROM read_json_auto('{{STORE_DIR}}/cve_store.json')
    WHERE "references" IS NOT NULL AND len("references") > 0
);

-- cve_fact: one row per CVE (from cve_store, the authoritative entity list), even
-- when it has no CPE and no CVSS. The headline 1:1 CVSS measures are folded in via
-- LEFT JOIN from the current single-row-per-CVE cvss_store; missing CVSS stays NULL
-- so aggregates ignore it. product_count / cwe_count are additive breadth measures
-- so a CVE can be ranked without joining the bridges. published_date_key /
-- last_modified_date_key are role-playing references into date_dim.
CREATE OR REPLACE TABLE cve_fact AS
SELECT
    c.cve_id,
    CAST(strftime(CAST(c.published AS TIMESTAMP), '%Y%m%d') AS INTEGER) AS published_date_key,
    CASE
        WHEN c.last_modified IS NOT NULL
        THEN CAST(strftime(CAST(c.last_modified AS TIMESTAMP), '%Y%m%d') AS INTEGER)
    END                                                                 AS last_modified_date_key,
    c.descriptions                                                      AS description,
    v.base_score,
    v.base_severity,
    v.attack_vector,
    v.attack_complexity,
    v.privileges_required,
    v.user_interaction,
    COALESCE(p.product_count, 0)                                        AS product_count,
    COALESCE(w.cwe_count, 0)                                            AS cwe_count
FROM read_json_auto('{{STORE_DIR}}/cve_store.json') c
LEFT JOIN read_json_auto('{{STORE_DIR}}/cvss_store.json') v USING (cve_id)
LEFT JOIN (
    SELECT cve_id, count(*) AS product_count FROM cve_cpe_bridge GROUP BY cve_id
) p USING (cve_id)
LEFT JOIN (
    SELECT cve_id, count(*) AS cwe_count FROM cve_cwe_bridge GROUP BY cve_id
) w USING (cve_id);
