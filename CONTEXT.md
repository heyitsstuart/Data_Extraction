# Pipeline Context

## What This Project Does

Incrementally ingests CVE (Common Vulnerabilities and Exposures) data from the NVD API v2 and transforms it into two structured JSON stores: one for CVE records and one for their associated CPE (Common Platform Enumeration) records. Each pipeline run fetches only data published or modified since the last run, so the stores grow incrementally rather than being rebuilt from scratch.

---

## Current State

| Metric | Value |
|--------|-------|
| CVEs in store | 67 |
| CPEs in store | 93 |
| Last pipeline run | 2026-05-23T07:31:53 |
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
                                        ▼
                         CVEStore.bulk_update()
                           (one load + one atomic save)
                                        ▼
                      data/processed/cve_store.json
                      data/processed/cpe_store.json
                      data/processed/checkpoint.json
                      data/last_run.txt
```

---

## Module Map

| Module | Responsibility |
|--------|---------------|
| `src/extract/cve_api.py` | Fetches published and modified CVEs from NVD API v2 with pagination and retry/backoff |
| `src/transform/merger.py` | Deduplicates CVEs from both feeds; keeps the record with the newer timestamp |
| `src/transform/cpe_extractor.py` | Walks `configurations → nodes → cpeMatch` and extracts `criteria` strings for vulnerable entries |
| `src/transform/normalizer.py` | Parses CPE 2.3 strings into structured dicts; applies normalization rules |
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
  "cve_id": "CVE-2005-4900",
  "description": "...",
  "published": "2016-10-14T16:59:00.187",
  "last_modified": "2024-01-01T00:00:00Z"   // present if the CVE has been modified
}
```

### `data/processed/cpe_store.json`

Array of normalized CPE records. Each entry carries the `cve_id` of the CVE it belongs to:

```json
{
  "cve_id": "CVE-2005-4900",
  "part": "APPLICATION",
  "vendor": "google",
  "product": "chrome",
  "version": "ANY",
  "update": "ANY",
  "edition": "ANY",
  "target_software": "ANY",
  "target_hardware": "ANY"
}
```

CVEs with no extractable CPE data receive one NULL record (all fields set to `"NULL"`) so every CVE has at least one CPE row.

### `data/processed/checkpoint.json`

Written after every successful save:

```json
{
  "lastUpdatedAt": "2026-05-23T07:31:53.200414",
  "totalCVEs": 67,
  "totalCPEs": 93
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

## Incremental Update Logic

`CVEStore.bulk_update` applies this logic in a single load/save cycle:

- **New CVE** (not in store) → appended
- **Known CVE, incoming is strictly newer** (`last_modified or published` comparison) → record and CPEs replaced
- **Known CVE, incoming is same age or older** → skipped (no write for that record)

One atomic write covers the entire batch regardless of batch size.

---

## Persistence Architecture

`CVEStore` accepts any backend that satisfies the `StoreBackend` protocol (`load_cves`, `load_cpes`, `save`).

| Backend | Used in |
|---------|---------|
| `FilesystemBackend(directory)` | Production — atomic `.tmp` → `os.replace` writes |
| `InMemoryBackend(cves, cpes)` | Tests — no filesystem; `saved_calls` list records every save for assertion |

Pipeline functions (`run_pipeline`, `append_new_cve_to_stores`, `replace_modified_cve`) accept an optional `store=` parameter. When omitted they default to `CVEStore(FilesystemBackend(OUTPUT_DIR))`.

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
