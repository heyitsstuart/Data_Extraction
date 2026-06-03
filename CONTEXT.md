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
   dim_date · dim_product · dim_cwe
   fact_cve · bridge_cve_product · bridge_cve_cwe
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
| `src/load/run_load.py` | `load_warehouse(con, store_dir)` renders `schema.sql`, runs it in a single transaction, and returns table row counts; `run()` connects to the on-disk warehouse. `__main__.py` is the `python -m src.load` CLI |
| `src/load/schema.sql` | Declarative star-schema build: `dim_date`, `dim_product`, `dim_cwe`, `fact_cve`, `bridge_cve_product`, `bridge_cve_cwe` via DuckDB `read_json_auto` |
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

`python -m src.load` builds a DuckDB star schema at `data/warehouse.duckdb` for analytical / research SQL. The build is **SQL-first** (`src/load/schema.sql`): DuckDB reads the JSON stores natively via `read_json_auto`, and every table is a `CREATE OR REPLACE … AS SELECT`. The whole build runs in **one transaction**, so a mid-load failure rolls back to the prior good warehouse. It is a **full rebuild** each run — the JSON stores already hold the deduped current state, so 20K rows rebuild in well under a second (and this scales to ~full-NVD before rebuild time becomes a concern).

### Schema

```
fact_cve            -- grain: 1 row per CVE (from cve_store)
  cve_id (PK), published_date_key → dim_date, last_modified_date_key → dim_date,
  published_ts, descriptions, references (LIST), and the 1:1 CVSS measures
  folded in: base_score, base_severity, attack_vector, attack_complexity,
  privileges_required, user_interaction
dim_date            -- 1 row per calendar day, generated gap-free across the data span
  date_key (PK, YYYYMMDD), full_date, year, quarter, month, month_name, day,
  day_of_week, is_weekend
dim_product         -- deduped affected products
  product_key (PK = md5 of the 8 CPE fields), part, vendor, product, version,
  update, edition, target_software, target_hardware
dim_cwe             -- distinct CWE ids (cwe_id PK, e.g. 'CWE-79')
bridge_cve_product(cve_id, product_key)   -- many-to-many CVE ↔ product
bridge_cve_cwe(cve_id, cwe_id)            -- many-to-many CVE ↔ CWE
```

### Modeling rules

- **`fact_cve` always has one row per CVE**, including CVEs with no CPE (~58%) and no CVSS (~14%). It is derived from `cve_store` (the authoritative entity list), CVSS folded in via `LEFT JOIN`.
- **Missing data is `NULL`, never a sentinel.** Aggregates over the float `base_score` (`AVG`, `MIN`, percentiles) ignore the NULL rows automatically; `COUNT(base_score)` vs `COUNT(*)` gives scored-coverage for free. Apply `COALESCE(base_severity, 'UNKNOWN')` **at query time** for a labeled bucket.
- **`dim_date` is one-row-per-day**, not per-CVE: many CVEs sharing a date all reference the same day row. `published` and `last_modified` are a role-playing dimension (two FKs into the same `dim_date`).
- **Keys:** natural where clean (`cwe_id`, `date_key`); a deterministic md5 hash only for `dim_product`, recomputed identically in the bridge so no join-back is needed.
- `references` is a DuckDB `LIST(VARCHAR)` column on `fact_cve` (explode with `unnest`); FK constraints and manual indexes are intentionally omitted (columnar engine + clean derivation make them redundant).

### Example queries

```sql
-- Severity breakdown, with the no-CVSS CVEs as an explicit bucket
SELECT COALESCE(base_severity, '(none)') AS severity, count(*)
FROM fact_cve GROUP BY 1 ORDER BY 2 DESC;

-- Top vendors by CVE count
SELECT d.vendor, count(DISTINCT b.cve_id) AS cves
FROM bridge_cve_product b JOIN dim_product d USING (product_key)
GROUP BY 1 ORDER BY 2 DESC LIMIT 10;

-- CVEs published per month (gap-free thanks to dim_date)
SELECT dd.year, dd.month, count(*) 
FROM fact_cve f JOIN dim_date dd ON f.published_date_key = dd.date_key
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

Tests do not touch the real `data/processed/` directory or `data/warehouse.duckdb`. Store tests use `InMemoryBackend`; filesystem tests use `tmp_path` fixtures. Warehouse loader tests (`tests/test_load_warehouse.py`) build the star schema in an in-memory DuckDB (`:memory:`) from tiny JSON fixtures and assert row counts, referential integrity, dimension dedup, NULL-on-missing-CVSS, and load idempotency.
