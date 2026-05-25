# Pipeline Context

## What This Project Does

Incrementally ingests CVE (Common Vulnerabilities and Exposures) data from the NVD API v2 and transforms it into three structured JSON stores: one for CVE records, one for associated CPE (Common Platform Enumeration) records, and one for CVSS v3.1 scoring metrics. Each pipeline run fetches only data published or modified since the last run, so the stores grow incrementally rather than being rebuilt from scratch.

---

## Current State

| Metric | Value |
|--------|-------|
| CVEs in store | 14 |
| CPEs in store | 22 |
| CVSS records in store | 14 |
| Last pipeline run | 2026-05-25T22:37:34 |
| Store location | `data/processed/` |

---

## How to Run

```
python -m src.pipeline.run_pipeline
```

This fetches all CVEs published or modified since the timestamp in `data/last_run.txt`, merges them with the existing stores, and updates all output files.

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

---

## Module Map

| Module | Responsibility |
|--------|---------------|
| `src/extract/cve_api.py` | Fetches published and modified CVEs from NVD API v2 with pagination and retry/backoff; extracts `descriptions`, `references`, `cwe`, `configurations`, and `metrics` from each raw entry via `_transform_cve()` |
| `src/transform/merger.py` | Deduplicates CVEs from both feeds; keeps the record with the newer timestamp |
| `src/transform/cpe_extractor.py` | Walks `configurations → nodes → cpeMatch` and extracts `criteria` strings for vulnerable entries |
| `src/transform/normalizer.py` | Parses CPE 2.3 strings into structured dicts; applies normalization rules |
| `src/transform/cvss_extractor.py` | Extracts CVSS v3.1 metrics from `metrics.cvssMetricV31`; prefers `"Primary"` entry, falls back to first available |
| `src/store/cve_store.py` | `CVEStore` class with `append`, `replace`, and `bulk_update` operations; `StoreBackend` protocol |
| `src/store/backends.py` | `FilesystemBackend` (atomic writes, checkpoint) and `InMemoryBackend` (test double) |
| `src/pipeline/run_pipeline.py` | Orchestrates the full pipeline; exposes `run_pipeline`, `append_new_cve_to_stores`, `replace_modified_cve` |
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

CVEs with no extractable CPE data receive one NULL record (all fields set to `"NULL"`) so every CVE has at least one CPE row.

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

- `base_score` — float when present; JSON `null` when no CVSS v3.1 data exists.
- All other fields — string when present; `"NULL"` when no CVSS v3.1 data exists.
- Every CVE always has exactly one row; the record is updated when modified CVE data arrives with CVSS metrics.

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
| No v3.1 entries at all | `base_score: null`, all string fields `"NULL"` |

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

Validation is skipped silently if `jsonschema` is not installed. Install with `pip install jsonschema`.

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

Tests do not touch the real `data/processed/` directory. Store tests use `InMemoryBackend`; filesystem tests use `tmp_path` fixtures.
