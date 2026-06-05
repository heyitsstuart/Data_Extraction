# Pipeline Context

## What This Project Does

Incrementally ingests CVE (Common Vulnerabilities and Exposures) data from the NVD API v2 and transforms it into three structured JSON stores: one for CVE records, one for associated CPE (Common Platform Enumeration) records, and one for CVSS v3.1 scoring metrics. Each pipeline run fetches only data published or modified since the last run, so the stores grow incrementally rather than being rebuilt from scratch.

A separate **load** step (`src/load/`) builds a DuckDB star-schema data warehouse from those JSON stores for analytical / research SQL. The load is a full rebuild — it re-derives the whole warehouse from the current stores each run — and is decoupled from extraction, so it can run independently without hitting the NVD API.

---

## Current State

| Metric | Value |
|--------|-------|
| CVEs in store | 4,202 |
| CPEs in store | 20,800 |
| CVSS records in store | 3,610 |
| Last pipeline run | 2026-06-03T13:53:53 |
| Store location | `data/processed/` |
| Warehouse location | `data/warehouse.duckdb` (generated; git-ignored) |

---

## How to Run

```
python -m src.pipeline.run_pipeline
```

This fetches all CVEs published or modified since the timestamp in `data/last_run.txt`, merges them with the existing stores, and updates all output files.

To (re)build the DuckDB warehouse from the current JSON stores:

```
python -m src.load
```

This is a full rebuild — it truncates and re-derives every table from `data/processed/*.json` inside a single transaction, then prints a row-count summary. Safe to run anytime; it never touches the NVD API.

---

## Pipeline Flow

```
NVD API v2
  └─ fetch_published_cves(last_run)   ─┐
  └─ fetch_modified_cves(last_run)    ─┤
                                        ▼
                             merge_cve_records()
                             (dedup by cve_id, keep newer timestamp)
                                        ▼
                         for each incoming CVE:
                           _build_cpe_records()
                           (extract criteria strings → normalize)
                           extract_cvss()
                           (extract CVSS v3.1 metrics)
                                        ▼
                         CVEStore.bulk_update()
                           (one load + one atomic save)
                                        ▼
                      data/processed/cve_store.json
                      data/processed/cpe_store.json
                      data/processed/cvss_store.json
                      data/processed/checkpoint.json
                      data/last_run.txt
```

The warehouse load is a separate, decoupled step that reads those JSON stores:

```
data/processed/*.json
        │
   python -m src.load
        │  (DuckDB read_json_auto + CREATE OR REPLACE, single transaction)
        ▼
data/warehouse.duckdb
   core star:  cve_fact · date_dim · cpe_dim · cwe_dim
               cve_cpe_bridge · cve_cwe_bridge · cve_reference_bridge
   marts:      (harness in place; concrete marts land in later slices)
```

---

## Module Map

| Module | Responsibility |
|--------|---------------|
| `src/extract/cve_api.py` | Fetches published and modified CVEs from NVD API v2 with pagination and retry/backoff; extracts `descriptions`, `references`, `cwe`, `configurations`, and `metrics` from each raw entry via `_transform_cve()`. `_clean_description()` folds whitespace artifacts and Unicode punctuation (smart quotes, en/em dashes, non-breaking hyphen, ellipsis) to ASCII |
| `src/transform/merger.py` | Deduplicates CVEs from both feeds; keeps the record with the newer timestamp |
| `src/transform/cpe_extractor.py` | Walks `configurations → nodes → cpeMatch` and extracts `criteria` strings for vulnerable entries |
| `src/transform/normalizer.py` | Parses CPE 2.3 strings into structured dicts; applies normalization rules |
| `src/transform/cvss_extractor.py` | Extracts CVSS v3.1 metrics from `metrics.cvssMetricV31`; prefers `"Primary"` entry, falls back to first available |
| `src/store/cve_store.py` | `CVEStore` class with `append`, `replace`, and `bulk_update` operations; `StoreBackend` protocol |
| `src/store/backends.py` | `FilesystemBackend` (atomic writes, checkpoint) and `InMemoryBackend` (test double) |
| `src/pipeline/run_pipeline.py` | Orchestrates the full pipeline; exposes `run_pipeline`, `append_new_cve_to_stores`, `replace_modified_cve`. `_build_cpe_records()` normalizes and **deduplicates** a CVE's CPEs (distinct raw strings can collapse to identical normalized rows) |
| `src/load/run_load.py` | `load_warehouse(con, store_dir)` runs `build_star` (schema.sql) then `build_marts` (marts.sql) in a single transaction and returns table row counts; `run()` connects to the on-disk warehouse. `STAR_TABLES` / `MART_VIEWS` / `TABLES` name the built objects. `__main__.py` is the `python -m src.load` CLI |
| `src/load/schema.sql` | Declarative core star build: `cve_fact`, `date_dim`, `cpe_dim`, `cwe_dim`, `cve_cpe_bridge`, `cve_cwe_bridge`, `cve_reference_bridge` via DuckDB `read_json_auto` |
| `src/load/marts.sql` | Derived marts layer (thin `CREATE OR REPLACE … AS SELECT` projections off the star). Two-layer build harness; concrete marts land in later slices |
| `src/config/config.py` | Constants: `OUTPUT_DIR`, `LAST_RUN_FILE`, `API_URL`, `API_KEY` |

---

## Output Files

### `data/processed/cve_store.json`

Array of CVE records. Each entry:

```json
{
  "cve_id": "CVE-2025-13118",
  "descriptions": "A vulnerability was detected...",
  "published": "2025-11-13T15:15:50.653",
  "last_modified": "2026-04-29T01:00:01.613",
  "references": [
    "https://github.com/Hwwg/cve/issues/14"
  ],
  "cwe": ["CWE-266", "CWE-285"]
}
```

- `descriptions` — English description string extracted from the NVD `descriptions` array.
- `references` — flat array of URL strings; `[]` when none.
- `cwe` — array of CWE ID strings (e.g. `"CWE-79"`); `[]` when none.
- `last_modified` — present only when the CVE has been modified after initial publication.

### `data/processed/cpe_store.json`

Array of normalized CPE records. Each entry carries the `cve_id` of the CVE it belongs to:

```json
{
  "cve_id": "CVE-2025-13118",
  "part": "APPLICATION",
  "vendor": "macrozheng",
  "product": "mall",
  "version": "ANY",
  "update": "ANY",
  "edition": "ANY",
  "target_software": "ANY",
  "target_hardware": "ANY"
}
```

CVEs with no extractable CPE data have no entry in the CPE store.

### `data/processed/cvss_store.json`

Array of CVSS v3.1 metric records, one per CVE:

```json
{
  "cve_id": "CVE-2025-13118",
  "base_score": 4.3,
  "base_severity": "MEDIUM",
  "attack_vector": "NETWORK",
  "attack_complexity": "LOW",
  "privileges_required": "LOW",
  "user_interaction": "NONE"
}
```

- Only CVEs that have a CVSS v3.1 entry get a row — a CVE with no v3.1 metrics has **no** entry in this store (≈14% of CVEs). It is not represented with a null-filled row.
- `base_score` — float; `"NULL"` string fallback applies only to the individual string sub-fields when a v3.1 entry exists but a specific field is missing.
- The record is replaced when a newer modified-CVE version arrives.

### `data/processed/checkpoint.json`

Written after every successful save:

```json
{
  "lastUpdatedAt": "2026-05-25T22:37:34.887405+00:00",
  "totalCVEs": 14,
  "totalCPEs": 22,
  "totalCVSS": 14
}
```

### `data/last_run.txt`

ISO 8601 timestamp of the last completed pipeline run. Used as the `pubStartDate` / `lastModStartDate` window for the next run.

---

## Data Warehouse

`python -m src.load` builds a **two-layer** DuckDB warehouse at `data/warehouse.duckdb` for analytical / research SQL: a single-fact **core star** (source of truth) plus a derived **marts layer** (thin projections, one per analytical goal). The build is **SQL-first** (`src/load/schema.sql` + `src/load/marts.sql`): DuckDB reads the JSON stores natively via `read_json_auto`, and every object is a `CREATE OR REPLACE … AS SELECT`. The star and marts build in **one transaction**, so a mid-load failure rolls back to the prior good warehouse. It is a **full, idempotent rebuild** each run — the JSON stores already hold the deduped current state, so 20K rows rebuild in well under a second (and this scales to ~full-NVD before rebuild time becomes a concern). Table naming uses the suffix convention `*_fact` / `*_dim` / `*_bridge`.

> This is the foundational spine, built only from data already in the JSON stores. Enrichments owned by later slices — multi-version CVSS, CPE version ranges, reference tags/source, `vuln_status`/`source_identifier`, set-once `first_ingested`, CPE titles/deprecation, `cwe_type`, and the concrete marts — are intentionally absent for now. See `issues/prd.md`.

### Core star schema

```
cve_fact            -- grain: 1 row per CVE (from cve_store)
  cve_id (PK), published_date_key → date_dim, last_modified_date_key → date_dim,
  description, product_count, cwe_count, and the headline 1:1 CVSS measures
  folded in: base_score, base_severity, attack_vector, attack_complexity,
  privileges_required, user_interaction
date_dim            -- 1 row per calendar day, generated gap-free across the data span
  date_key (PK, YYYYMMDD), full_date, year, quarter, month, month_name, day,
  day_of_week, is_weekend
cpe_dim             -- deduped affected products
  cpe_key (PK = md5 of the 8 CPE fields), part, vendor, product, version,
  update, edition, target_software, target_hardware
cwe_dim             -- distinct CWE ids (cwe_id PK, e.g. 'CWE-79')
cve_cpe_bridge(cve_id, cpe_key)           -- many-to-many CVE ↔ product
cve_cwe_bridge(cve_id, cwe_id)            -- many-to-many CVE ↔ CWE
cve_reference_bridge(cve_id, url)         -- one row per reference url
```

### Modeling rules

- **`cve_fact` always has one row per CVE**, including CVEs with no CPE (~58%) and no CVSS (~14%). It is derived from `cve_store` (the authoritative entity list), CVSS folded in via `LEFT JOIN`. `product_count` / `cwe_count` are additive breadth measures so a CVE can be ranked without joining the bridges.
- **Missing data is `NULL`, never a sentinel.** Aggregates over the float `base_score` (`AVG`, `MIN`, percentiles) ignore the NULL rows automatically; `COUNT(base_score)` vs `COUNT(*)` gives scored-coverage for free. Apply `COALESCE(base_severity, 'UNKNOWN')` **at query time** for a labeled bucket.
- **`date_dim` is one-row-per-day**, not per-CVE: many CVEs sharing a date all reference the same day row. `published` and `last_modified` are a role-playing dimension (two FKs into the same `date_dim`).
- **Keys:** natural where clean (`cwe_id`, `date_key`); a deterministic md5 hash only for `cpe_dim`, recomputed identically in the bridge so no join-back is needed.
- References are exploded into `cve_reference_bridge` (one row per url); FK constraints and manual indexes are intentionally omitted (columnar engine + clean derivation make them redundant).

### Marts layer

`marts.sql` is the derived layer — thin `CREATE OR REPLACE … AS SELECT` projections off the star, one per analytical goal, rebuilt in the same transaction. The two-layer harness (`build_marts`, `MART_VIEWS`) is in place; concrete marts (`mart_severity_trends`, `mart_vendor_risk`, `mart_cvss_methodology`, `mart_exploitability`) land in later slices.

### Example queries

```sql
-- Severity breakdown, with the no-CVSS CVEs as an explicit bucket
SELECT COALESCE(base_severity, '(none)') AS severity, count(*)
FROM cve_fact GROUP BY 1 ORDER BY 2 DESC;

-- Top vendors by CVE count
SELECT d.vendor, count(DISTINCT b.cve_id) AS cves
FROM cve_cpe_bridge b JOIN cpe_dim d USING (cpe_key)
GROUP BY 1 ORDER BY 2 DESC LIMIT 10;

-- CVEs published per month (gap-free thanks to date_dim)
SELECT dd.year, dd.month, count(*) 
FROM cve_fact f JOIN date_dim dd ON f.published_date_key = dd.date_key
GROUP BY 1, 2 ORDER BY 1, 2;
```

---

## CPE Normalization Rules

CPE 2.3 string format:
```
cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:<edition>:<lang>:<sw_ed>:<target_sw>:<target_hw>:<other>
```

| Raw value | Normalized |
|-----------|-----------|
| `*` | `"ANY"` |
| `-` | `"NA"` |
| `_` in any token | replaced with space (e.g. `windows_10` → `windows 10`) |
| Part code `a` | `"APPLICATION"` |
| Part code `o` | `"OPERATING_SYSTEM"` |
| Part code `h` | `"HARDWARE"` |

Fields extracted: `part`, `vendor`, `product`, `version`, `update`, `edition`, `target_software` (index 10), `target_hardware` (index 11).

---

## CVSS Extraction Rules

Source: `metrics.cvssMetricV31` array in the NVD API response.

| Condition | Behaviour |
|-----------|-----------|
| `"Primary"` entry present | Use it |
| No `"Primary"`, other v3.1 entries present | Use first available entry |
| No v3.1 entries at all | Returns `None` → the CVE gets **no** CVSS record (skipped by the store) |
| Entry present but a string sub-field missing | That field stored as `"NULL"` |

Fields stored: `cve_id`, `base_score`, `base_severity`, `attack_vector`, `attack_complexity`, `privileges_required`, `user_interaction`.

---

## Incremental Update Logic

`CVEStore.bulk_update` applies this logic in a single load/save cycle:

- **New CVE** (not in store) → appended to cve, cpe, and cvss stores
- **Known CVE, incoming is strictly newer** (`last_modified or published` comparison) → record, CPEs, and CVSS replaced
- **Known CVE, incoming is same age or older** → skipped (no write for that record)

One atomic write covers all three stores for the entire batch regardless of batch size.

---

## Persistence Architecture

`CVEStore` accepts any backend that satisfies the `StoreBackend` protocol (`load_cves`, `load_cpes`, `load_cvss`, `save`).

| Backend | Used in |
|---------|---------|
| `FilesystemBackend(directory)` | Production — atomic `.tmp` → `os.replace` writes for all three stores |
| `InMemoryBackend(cves, cpes, cvsss)` | Tests — no filesystem; `saved_calls` list records every save for assertion |

Pipeline functions (`run_pipeline`, `append_new_cve_to_stores`, `replace_modified_cve`) accept an optional `store=` parameter. When omitted they default to `CVEStore(FilesystemBackend(OUTPUT_DIR))`.

---

## Schema Validation

All output records are validated against JSON schemas before the stores are written:

| Schema file | Validates |
|-------------|-----------|
| `cve_schema.json` | Every record in `cve_store.json` |
| `cpe_schema.json` | Every record in `cpe_store.json` |
| `cvss_schema.json` | Every record in `cvss_store.json` |

`jsonschema` is a declared project dependency (installed via `uv sync`). Validation is skipped silently if it is somehow unavailable.

---

## Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `NVD_API_URL` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | NVD API endpoint |
| `NVD_API_KEY` | _(empty)_ | API key — unauthenticated requests are rate-limited more aggressively |

Set these in a `.env` file at the project root (loaded automatically via `python-dotenv`).

---

## Running Tests

```
python -m pytest
```

Tests do not touch the real `data/processed/` directory or `data/warehouse.duckdb`. Store tests use `InMemoryBackend`; filesystem tests use `tmp_path` fixtures. Warehouse loader tests (`tests/test_load_warehouse.py`) build the core star + marts in an in-memory DuckDB (`:memory:`) from tiny JSON fixtures and assert the suffix naming, grains, referential integrity, dimension dedup, NULL-on-missing-CVSS, count measures, gap-free dates, the marts harness, and load idempotency.
