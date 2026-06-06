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
-- published/last_modified/first_ingested so time-series queries never skip an empty
-- period. Role-played by the published, last_modified, and first_ingested date keys
-- on cve_fact.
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
        UNION ALL
        SELECT CAST(first_ingested AS TIMESTAMP)::DATE
        FROM read_json_auto('{{STORE_DIR}}/cve_store.json')
        WHERE first_ingested IS NOT NULL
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
-- cpe_title / is_deprecated are enriched from the persisted NVD CPE dictionary
-- store (harvested by the pipeline, never the load — this join makes no API call).
-- The dictionary is keyed by full cpe_name; many names normalize to one cpe_key, so
-- it is collapsed per key here: a product is is_deprecated only when EVERY mapped
-- entry is deprecated (min over the flag), and the title is taken from a preferred
-- non-deprecated entry (arg_min over the same flag). read_json with explicit
-- columns + format='array' types the result even when the store is empty ('[]'),
-- so products with no dictionary entry simply LEFT JOIN to NULL title/deprecation.
CREATE OR REPLACE TABLE cpe_dim AS
WITH dict AS (
    SELECT
        md5(concat_ws('|~|', part, vendor, product, version, "update",
                      edition, target_software, target_hardware)) AS cpe_key,
        arg_min(title, CAST(is_deprecated AS INTEGER))      AS cpe_title,
        (min(CAST(is_deprecated AS INTEGER)) = 1)           AS is_deprecated
    FROM read_json('{{STORE_DIR}}/cpe_dictionary_store.json', format='array',
        columns={cpe_name: 'VARCHAR', part: 'VARCHAR', vendor: 'VARCHAR',
                 product: 'VARCHAR', version: 'VARCHAR', "update": 'VARCHAR',
                 edition: 'VARCHAR', target_software: 'VARCHAR',
                 target_hardware: 'VARCHAR', title: 'VARCHAR',
                 is_deprecated: 'BOOLEAN'})
    GROUP BY cpe_key
)
SELECT
    p.cpe_key, p.part, p.vendor, p.product, p.version, p."update",
    p.edition, p.target_software, p.target_hardware,
    d.cpe_title,
    d.is_deprecated
FROM (
    SELECT DISTINCT
        md5(concat_ws('|~|', part, vendor, product, version, "update",
                      edition, target_software, target_hardware)) AS cpe_key,
        part, vendor, product, version, "update",
        edition, target_software, target_hardware
    FROM read_json_auto('{{STORE_DIR}}/cpe_store.json')
) p
LEFT JOIN dict d USING (cpe_key);

-- cve_cpe_bridge: many-to-many link between CVEs and products, carrying the
-- affected-version window (start/end including/excluding) and is_vulnerable. The
-- windows live HERE, not on cpe_dim, so a product shared across CVEs (or appearing
-- with different ranges) is still one dim row but many bridge rows. version_*
-- columns are TRY_CAST to VARCHAR so an all-NULL column (read_json_auto infers it
-- as JSON on stores written before this slice) still loads as the expected type.
CREATE OR REPLACE TABLE cve_cpe_bridge AS
SELECT DISTINCT
    cve_id,
    md5(concat_ws('|~|', part, vendor, product, version, "update",
                  edition, target_software, target_hardware)) AS cpe_key,
    TRY_CAST(version_start_including AS VARCHAR) AS version_start_including,
    TRY_CAST(version_start_excluding AS VARCHAR) AS version_start_excluding,
    TRY_CAST(version_end_including AS VARCHAR)   AS version_end_including,
    TRY_CAST(version_end_excluding AS VARCHAR)   AS version_end_excluding,
    COALESCE(TRY_CAST(is_vulnerable AS BOOLEAN), TRUE) AS is_vulnerable
FROM read_json_auto('{{STORE_DIR}}/cpe_store.json');

-- cve_cwe_bridge: explode the per-CVE cwe[] array of {cwe_id, type} records into
-- link rows. cwe_type (Primary/Secondary) records the assignment confidence and
-- lives on the bridge; cwe_dim stays identity-only. TRY_CAST keeps the load robust
-- when a sparse type column is JSON-null on pre-slice stores.
CREATE OR REPLACE TABLE cve_cwe_bridge AS
SELECT DISTINCT cve_id, cwe_id, cwe_type
FROM (
    SELECT
        cve_id,
        w.cwe_id                    AS cwe_id,
        TRY_CAST(w.type AS VARCHAR) AS cwe_type
    FROM (
        SELECT cve_id, unnest(cwe) AS w
        FROM read_json_auto('{{STORE_DIR}}/cve_store.json')
        WHERE cwe IS NOT NULL AND len(cwe) > 0
    )
);

-- cwe_dim: distinct CWE identifiers, natural-keyed by the CWE id string.
CREATE OR REPLACE TABLE cwe_dim AS SELECT DISTINCT cwe_id FROM cve_cwe_bridge;

-- cvss_dim: distinct CVSS profiles, hash-keyed on version + vector. Scores are a
-- deterministic function of version + vector, so cardinality is bounded and the
-- DISTINCT collapses repeated profiles to one row. Source type/identifier live on
-- the bridge, not here, so the same profile shared by many CVEs is one dim row.
CREATE OR REPLACE TABLE cvss_dim AS
SELECT DISTINCT
    md5(concat_ws('|~|', cvss_version, vector_string)) AS cvss_key,
    cvss_version, vector_string, attack_vector, attack_complexity,
    privileges_required, user_interaction, scope,
    confidentiality_impact, integrity_impact, availability_impact,
    base_severity, base_score, exploitability_score, impact_score
FROM read_json_auto('{{STORE_DIR}}/cvss_store.json');

-- cve_cvss_bridge: links each CVE to all its CVSS records (every version x scorer),
-- carrying source_type (Primary/Secondary) and source_identifier. The cvss_key is
-- recomputed identically to cvss_dim so no join-back is needed.
CREATE OR REPLACE TABLE cve_cvss_bridge AS
SELECT DISTINCT
    cve_id,
    md5(concat_ws('|~|', cvss_version, vector_string)) AS cvss_key,
    source_type,
    source_identifier
FROM read_json_auto('{{STORE_DIR}}/cvss_store.json');

-- cve_reference_bridge: explode the per-CVE references[] array of {url, source,
-- tags} records into link rows. source is the contributing NVD source; tags is a
-- DuckDB LIST classifying the link (Patch / Exploit / Vendor Advisory / ...).
-- TRY_CAST(source) + CAST(tags AS VARCHAR[]) keep the load robust: on the migrated
-- store every reference has source NULL and tags [], which read_json_auto infers as
-- JSON / JSON[]; the casts normalize both to VARCHAR / VARCHAR[] so the populated
-- (post-reingestion) shape and the empty shape load identically.
CREATE OR REPLACE TABLE cve_reference_bridge AS
SELECT DISTINCT cve_id, url, source, tags
FROM (
    SELECT
        cve_id,
        r.url                          AS url,
        TRY_CAST(r.source AS VARCHAR)  AS source,
        CAST(r.tags AS VARCHAR[])      AS tags
    FROM (
        SELECT cve_id, unnest("references") AS r
        FROM read_json_auto('{{STORE_DIR}}/cve_store.json')
        WHERE "references" IS NOT NULL AND len("references") > 0
    )
);

-- headline_cvss: the single Primary / newest-version CVSS record per CVE, folded
-- onto cve_fact. Mirrors select_headline_cvss() in src/transform/cvss_extractor.py:
-- Primary scorer only, preferring v4.0 -> v3.1 -> v3.0 -> v2.0; NULL when a CVE has
-- no Primary record (no fallback to Secondary). The full set stays in cvss_dim via
-- cve_cvss_bridge.
CREATE OR REPLACE TABLE headline_cvss AS
SELECT cve_id, base_score, base_severity, attack_vector, attack_complexity,
       privileges_required, user_interaction
FROM (
    SELECT *, row_number() OVER (
        PARTITION BY cve_id
        ORDER BY CASE cvss_version
            WHEN '4.0' THEN 4 WHEN '3.1' THEN 3 WHEN '3.0' THEN 2 WHEN '2.0' THEN 1
            ELSE 0 END DESC
    ) AS rn
    FROM read_json_auto('{{STORE_DIR}}/cvss_store.json')
    WHERE source_type = 'Primary'
) WHERE rn = 1;

-- cve_fact: one row per CVE (from cve_store, the authoritative entity list), even
-- when it has no CPE and no CVSS. The headline CVSS measures are folded in from the
-- Primary/newest selection above; missing (no Primary) stays NULL so aggregates
-- ignore it. product_count / cwe_count are additive breadth measures so a CVE can be
-- ranked without joining the bridges. published_date_key / last_modified_date_key /
-- first_ingested_date_key are role-playing references into date_dim (first_ingested
-- NULL until a CVE is re-seen after first-ingested tracking shipped). vuln_status /
-- source_identifier are degenerate attributes; is_rejected is derived from status.
CREATE OR REPLACE TABLE cve_fact AS
SELECT
    c.cve_id,
    CAST(strftime(CAST(c.published AS TIMESTAMP), '%Y%m%d') AS INTEGER) AS published_date_key,
    CASE
        WHEN c.last_modified IS NOT NULL
        THEN CAST(strftime(CAST(c.last_modified AS TIMESTAMP), '%Y%m%d') AS INTEGER)
    END                                                                 AS last_modified_date_key,
    -- TRY_CAST AS VARCHAR normalizes these sparse enrichment columns: read_json_auto
    -- infers an all-NULL column as JSON, which can't be compared to a string or cast
    -- to a timestamp directly. TRY_CAST collapses JSON-null to SQL NULL and is an
    -- identity on the populated VARCHAR shape, so both load paths behave identically.
    CASE
        WHEN c.first_ingested IS NOT NULL
        THEN CAST(strftime(CAST(TRY_CAST(c.first_ingested AS VARCHAR) AS TIMESTAMP), '%Y%m%d') AS INTEGER)
    END                                                                 AS first_ingested_date_key,
    TRY_CAST(c.vuln_status AS VARCHAR)                                  AS vuln_status,
    TRY_CAST(c.source_identifier AS VARCHAR)                            AS source_identifier,
    COALESCE(TRY_CAST(c.vuln_status AS VARCHAR) = 'Rejected', FALSE)    AS is_rejected,
    c.descriptions                                                      AS description,
    h.base_score,
    h.base_severity,
    h.attack_vector,
    h.attack_complexity,
    h.privileges_required,
    h.user_interaction,
    COALESCE(p.product_count, 0)                                        AS product_count,
    COALESCE(w.cwe_count, 0)                                            AS cwe_count,
    -- Reference breadth + the common "is there a patch/exploit/advisory" booleans,
    -- derived from the tags LIST on cve_reference_bridge. COALESCE so a CVE with no
    -- references is 0 / FALSE rather than NULL.
    COALESCE(r.reference_count, 0)                                      AS reference_count,
    COALESCE(r.has_patch_ref, FALSE)                                    AS has_patch_ref,
    COALESCE(r.has_exploit_ref, FALSE)                                  AS has_exploit_ref,
    COALESCE(r.has_vendor_advisory, FALSE)                              AS has_vendor_advisory
FROM read_json_auto('{{STORE_DIR}}/cve_store.json') c
LEFT JOIN headline_cvss h USING (cve_id)
LEFT JOIN (
    SELECT cve_id, count(*) AS product_count FROM cve_cpe_bridge GROUP BY cve_id
) p USING (cve_id)
LEFT JOIN (
    SELECT cve_id, count(*) AS cwe_count FROM cve_cwe_bridge GROUP BY cve_id
) w USING (cve_id)
LEFT JOIN (
    SELECT
        cve_id,
        count(*)                                       AS reference_count,
        bool_or(list_contains(tags, 'Patch'))          AS has_patch_ref,
        bool_or(list_contains(tags, 'Exploit'))        AS has_exploit_ref,
        bool_or(list_contains(tags, 'Vendor Advisory')) AS has_vendor_advisory
    FROM cve_reference_bridge GROUP BY cve_id
) r USING (cve_id);

-- headline_cvss is an internal build scaffold, not part of the published star.
DROP TABLE headline_cvss;
