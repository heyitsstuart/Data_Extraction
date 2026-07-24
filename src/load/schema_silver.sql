-- Core star-schema build for the CVE data warehouse, reading the SILVER tier
-- (issue 007). This is the near 1:1 `read_json_auto` -> `read_parquet` swap of
-- src/load/schema.sql: the star shape (tables, columns, md5 keys) is identical, so the
-- marts (src/load/marts.sql, which read the star, not the stores) build unchanged on
-- top. {{SILVER_DIR}} is substituted by the loader with the forward-slash path to
-- data/silver. The loader wraps every statement (star + marts) in a single transaction.
--
-- Two structural differences from the JSON build, both shape-preserving:
--  * silver splits the per-CVE references[]/cwe[] arrays (embedded in cve_store.json)
--    into their own flat datasets, so cve_reference_bridge / cve_cwe_bridge read those
--    directly instead of unnest()-ing an array column;
--  * silver carries no first_ingested column (it is store-ingestion bookkeeping, not
--    derivable from bronze), so first_ingested_date_key is kept on cve_fact but NULL.
--    Row counts and md5 keys are unaffected, so migration parity (issue 008) holds.

-- date_dim: one row per calendar day, gap-free across the span of published /
-- last_modified (the two date roles silver carries). Role-played by the date keys on
-- cve_fact.
CREATE OR REPLACE TABLE date_dim AS
WITH bounds AS (
    SELECT min(d) AS min_d, max(d) AS max_d
    FROM (
        SELECT CAST(published AS TIMESTAMP)::DATE AS d
        FROM read_parquet('{{SILVER_DIR}}/cve/*/*.parquet')
        UNION ALL
        SELECT CAST(last_modified AS TIMESTAMP)::DATE
        FROM read_parquet('{{SILVER_DIR}}/cve/*/*.parquet')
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

-- cpe_dim: deduped affected products, keyed by a deterministic md5 hash of the eight
-- CPE identity fields (computed identically to the JSON build, so keys are parity-
-- verifiable). cpe_title / is_deprecated are enriched from the silver CPE dictionary
-- catalog, collapsed per cpe_key: deprecated only when EVERY mapped entry is deprecated
-- (min over the flag), title from a preferred non-deprecated entry (arg_min). A product
-- with no dictionary entry simply LEFT JOINs to NULL title/deprecation.
CREATE OR REPLACE TABLE cpe_dim AS
WITH dict AS (
    SELECT
        md5(concat_ws('|~|', part, vendor, product, version, "update",
                      edition, target_software, target_hardware)) AS cpe_key,
        arg_min(title, CAST(is_deprecated AS INTEGER))      AS cpe_title,
        (min(CAST(is_deprecated AS INTEGER)) = 1)           AS is_deprecated
    FROM read_parquet('{{SILVER_DIR}}/cpe_dictionary/data.parquet')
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
    FROM read_parquet('{{SILVER_DIR}}/cpe_match/*/*.parquet')
) p
LEFT JOIN dict d USING (cpe_key);

-- cve_cpe_bridge: many-to-many CVE<->product link carrying the affected-version window
-- and is_vulnerable. The windows live HERE, not on cpe_dim. silver typed these columns
-- as VARCHAR / BOOLEAN already, so no TRY_CAST is needed; is_vulnerable still defaults
-- TRUE if absent.
CREATE OR REPLACE TABLE cve_cpe_bridge AS
SELECT DISTINCT
    cve_id,
    md5(concat_ws('|~|', part, vendor, product, version, "update",
                  edition, target_software, target_hardware)) AS cpe_key,
    version_start_including,
    version_start_excluding,
    version_end_including,
    version_end_excluding,
    COALESCE(is_vulnerable, TRUE) AS is_vulnerable
FROM read_parquet('{{SILVER_DIR}}/cpe_match/*/*.parquet');

-- cve_cwe_bridge: silver carries cwe as its own flat dataset (already exploded to one
-- row per {cve_id, cwe_id, cwe_type}), so this is a direct read — no unnest. cwe_type
-- (Primary/Secondary) lives on the bridge; cwe_dim stays identity-only.
CREATE OR REPLACE TABLE cve_cwe_bridge AS
SELECT DISTINCT cve_id, cwe_id, cwe_type
FROM read_parquet('{{SILVER_DIR}}/cwe/*/*.parquet')
WHERE cwe_id IS NOT NULL;

-- cwe_dim: distinct CWE identifiers, natural-keyed by the CWE id string, enriched from the
-- silver MITRE CWE catalog (issue 003) with a human-readable name, abstraction level, and
-- description. A cwe_id present in the bridge but absent from the catalog (e.g.
-- NVD-CWE-noinfo / NVD-CWE-Other) keeps NULL attributes and is not dropped. (This reverses
-- the earlier "cwe_dim stays a bare cwe_id" decision, now that weakness_mart needs names.)
CREATE OR REPLACE TABLE cwe_dim AS
WITH ids AS (SELECT DISTINCT cwe_id FROM cve_cwe_bridge)
SELECT
    i.cwe_id,
    cat.name        AS cwe_name,
    cat.abstraction AS abstraction,
    cat.description AS description
FROM ids i
LEFT JOIN read_parquet('{{SILVER_DIR}}/cwe_catalog/data.parquet') cat USING (cwe_id);

-- cvss_dim: distinct CVSS profiles, hash-keyed on version + vector (recomputed
-- identically to the JSON build). Source type/identifier live on the bridge.
CREATE OR REPLACE TABLE cvss_dim AS
SELECT DISTINCT
    md5(concat_ws('|~|', cvss_version, vector_string)) AS cvss_key,
    cvss_version, vector_string, attack_vector, attack_complexity,
    privileges_required, user_interaction, scope,
    confidentiality_impact, integrity_impact, availability_impact,
    base_severity, base_score, exploitability_score, impact_score
FROM read_parquet('{{SILVER_DIR}}/cvss/*/*.parquet');

-- cve_cvss_bridge: links each CVE to all its CVSS records (every version x scorer),
-- carrying source_type + source_identifier. cvss_key recomputed identically to cvss_dim.
CREATE OR REPLACE TABLE cve_cvss_bridge AS
SELECT DISTINCT
    cve_id,
    md5(concat_ws('|~|', cvss_version, vector_string)) AS cvss_key,
    source_type,
    source_identifier
FROM read_parquet('{{SILVER_DIR}}/cvss/*/*.parquet');

-- cve_reference_bridge: silver carries references as their own flat dataset (one row
-- per {cve_id, url, source, tags}), so this is a direct read — no unnest. tags is
-- already a DuckDB LIST (VARCHAR[]) in silver Parquet.
CREATE OR REPLACE TABLE cve_reference_bridge AS
SELECT DISTINCT cve_id, url, source, tags
FROM read_parquet('{{SILVER_DIR}}/reference/*/*.parquet')
WHERE url IS NOT NULL;

-- headline_cvss: the single Primary / newest-version CVSS record per CVE, folded onto
-- cve_fact. Mirrors select_headline_cvss(): Primary scorer only, preferring
-- v4.0 -> v3.1 -> v3.0 -> v2.0; NULL when a CVE has no Primary record.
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
    FROM read_parquet('{{SILVER_DIR}}/cvss/*/*.parquet')
    WHERE source_type = 'Primary'
) WHERE rn = 1;

-- secondary_cvss (issue 158): the representative Secondary (CNA / vendor / ADP) score per
-- CVE, folded onto cve_fact ALONGSIDE the headline -- never merged into it. The silver tier
-- has always carried these rows (they reach cvss_dim + cve_cvss_bridge intact); only the
-- headline fold above filtered them out, which is why a CVE scored by its CNA but not yet
-- by NVD read as scoreless. Keeping the two folds separate means no published severity
-- number changes meaning: base_severity stays "what NVD says", and score_provenance below
-- is what tells a caller which of the three cases a NULL headline actually is.
--
-- Built for EVERY CVE with a Secondary row, not just headline-less ones, so a detail view
-- can show "NVD 9.8 / vendor 9.9" disagreement. Mirrors select_secondary_cvss(): newest
-- version, then highest base_score (under-reporting risk is the worse error), then
-- source_identifier -- a total order, so the rebuild is deterministic.
CREATE OR REPLACE TABLE secondary_cvss AS
SELECT cve_id, base_score, base_severity, cvss_version, source_identifier, scorer_count
FROM (
    SELECT *,
        count(DISTINCT source_identifier) OVER (PARTITION BY cve_id) AS scorer_count,
        row_number() OVER (
            PARTITION BY cve_id
            ORDER BY CASE cvss_version
                WHEN '4.0' THEN 4 WHEN '3.1' THEN 3 WHEN '3.0' THEN 2 WHEN '2.0' THEN 1
                ELSE 0 END DESC,
            base_score DESC NULLS LAST,
            source_identifier NULLS FIRST
        ) AS rn
    FROM read_parquet('{{SILVER_DIR}}/cvss/*/*.parquet')
    WHERE source_type = 'Secondary'
) WHERE rn = 1;

-- cve_fact: one row per CVE (from the silver cve dataset, the authoritative entity
-- list), even with no CPE and no CVSS. Headline CVSS measures are folded in; missing
-- stays NULL. product_count / cwe_count / reference_count are additive breadth measures.
-- published_date_key / last_modified_date_key role-play into date_dim;
-- first_ingested_date_key is kept for shape parity but NULL (silver carries no
-- first_ingested). vuln_status / source_identifier are degenerate; is_rejected derives
-- from status.
CREATE OR REPLACE TABLE cve_fact AS
SELECT
    c.cve_id,
    CAST(strftime(CAST(c.published AS TIMESTAMP), '%Y%m%d') AS INTEGER) AS published_date_key,
    CASE
        WHEN c.last_modified IS NOT NULL
        THEN CAST(strftime(CAST(c.last_modified AS TIMESTAMP), '%Y%m%d') AS INTEGER)
    END                                                                 AS last_modified_date_key,
    CAST(NULL AS INTEGER)                                               AS first_ingested_date_key,
    c.vuln_status                                                      AS vuln_status,
    c.source_identifier                                                AS source_identifier,
    COALESCE(c.vuln_status = 'Rejected', FALSE)                        AS is_rejected,
    c.description                                                      AS description,
    h.base_score,
    h.base_severity,
    h.attack_vector,
    h.attack_complexity,
    h.privileges_required,
    h.user_interaction,
    COALESCE(p.product_count, 0)                                        AS product_count,
    COALESCE(w.cwe_count, 0)                                            AS cwe_count,
    COALESCE(r.reference_count, 0)                                      AS reference_count,
    COALESCE(r.has_patch_ref, FALSE)                                    AS has_patch_ref,
    COALESCE(r.has_exploit_ref, FALSE)                                  AS has_exploit_ref,
    COALESCE(r.has_vendor_advisory, FALSE)                              AS has_vendor_advisory,
    -- KEV prioritization signals, folded in via LEFT JOIN to the silver KEV catalog
    -- (issue 001), like the headline-CVSS fold. A CVE absent from KEV is FALSE/NULL, not
    -- dropped. Dates are carried as raw DATE attributes (TRY_CAST off silver's ISO
    -- strings) so SLA/overdue math is exact and date_dim's coverage span is undisturbed.
    (k.cve_id IS NOT NULL)                                              AS is_kev,
    TRY_CAST(k.date_added AS DATE)                                      AS kev_date_added,
    TRY_CAST(k.due_date AS DATE)                                        AS kev_due_date,
    COALESCE(k.known_ransomware_use, FALSE)                             AS known_ransomware_use,
    -- EPSS exploit-probability signals, folded in via LEFT JOIN to the silver EPSS
    -- catalog (issue 002). The catalog is the latest snapshot only and is already
    -- filtered to CVEs in silver, so this is a plain LEFT JOIN; a CVE with no EPSS row
    -- gets NULL scores and is not dropped. score_date is TRY_CAST off silver's ISO string.
    e.epss_score                                                        AS epss_score,
    e.epss_percentile                                                   AS epss_percentile,
    TRY_CAST(e.score_date AS DATE)                                      AS epss_score_date,
    -- Secondary (CNA / vendor) CVSS, folded in beside the NVD headline (issue 158).
    -- NULL means "no secondary score", never "no score" -- score_provenance says which.
    s.base_score                                                        AS secondary_base_score,
    s.base_severity                                                     AS secondary_base_severity,
    s.cvss_version                                                      AS secondary_cvss_version,
    s.source_identifier                                                 AS secondary_source_identifier,
    -- A count, so 0 is the truthful value for "nobody else scored it", not a sentinel.
    COALESCE(s.scorer_count, 0)                                         AS secondary_scorer_count,
    -- The three-way distinction issue 158 exists to draw, resolved once at build time so no
    -- consumer re-derives it from two NULL checks (and none can disagree about the answer):
    --   NVD            - NVD scored it; the headline columns are populated.
    --   SECONDARY_ONLY - no NVD score, but a CNA/vendor scored it. NOT "unscored".
    --   NONE           - genuinely no CVSS from any source, anywhere.
    CASE
        WHEN h.base_score IS NOT NULL THEN 'NVD'
        WHEN s.base_score IS NOT NULL THEN 'SECONDARY_ONLY'
        ELSE 'NONE'
    END                                                                 AS score_provenance,
    -- The best score anyone has given this CVE -- NVD's when it exists, its CNA's otherwise.
    --
    -- This exists because "what has NVD rated critical?" and "what IS critical?" are
    -- different questions, and the console was answering the first while looking like it
    -- answered the second. AGGREGATES (severity_trends / remediation / headline_stats) stay
    -- on base_severity: a measure whose definition moves is worthless for a trend. RETRIEVAL
    -- (filters, search, the notable-activity gate) reads these instead, because a severity
    -- filter that hides 85 critical known-exploited CVEs is wrong in the direction that gets
    -- someone breached. Provenance is never lost -- score_provenance rides alongside, and
    -- every row that renders one of these says which source it came from.
    --
    -- 'NONE' is a real CVSS v3.1/v4.0 severity (base score 0.0), NOT an absence, so it is
    -- carried through verbatim rather than folded into NULL -- the null-not-sentinel rule
    -- read in the other direction. NULL here still means "nobody scored it".
    COALESCE(h.base_severity, s.base_severity)                          AS effective_base_severity,
    COALESCE(h.base_score, s.base_score)                                AS effective_base_score
FROM read_parquet('{{SILVER_DIR}}/cve/*/*.parquet') c
LEFT JOIN headline_cvss h USING (cve_id)
LEFT JOIN secondary_cvss s USING (cve_id)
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
) r USING (cve_id)
LEFT JOIN read_parquet('{{SILVER_DIR}}/kev/data.parquet') k USING (cve_id)
LEFT JOIN read_parquet('{{SILVER_DIR}}/epss/data.parquet') e USING (cve_id);

-- headline_cvss / secondary_cvss are internal build scaffolds, not part of the published
-- star: both are already folded onto cve_fact, and every underlying row stays addressable
-- through cve_cvss_bridge -> cvss_dim.
DROP TABLE headline_cvss;
DROP TABLE secondary_cvss;

-- kev_dim: KEV's descriptive text, keyed by cve_id, for the CVE detail page (issue 001).
-- The scalar prioritization signals live on cve_fact; this dim keeps the prose off the
-- fact. KEV publishes one entry per CVE, so cve_id is the natural key.
CREATE OR REPLACE TABLE kev_dim AS
SELECT cve_id, vulnerability_name, short_description, required_action
FROM read_parquet('{{SILVER_DIR}}/kev/data.parquet');
