# Pipeline Context

## What This Project Does

Incrementally ingests CVE (Common Vulnerabilities and Exposures) data from the NVD API v2 through a **medallion architecture** (bronze → silver → gold): raw NVD pages land verbatim in **bronze** (immutable NDJSON), are derived into typed, deduplicated **silver** Parquet, and are rebuilt into a **gold** DuckDB star-schema warehouse for analytical / research SQL. CVSS is captured for all versions (v2.0/v3.0/v3.1/v4.0) and both Primary and Secondary scorers (multiple rows per CVE). Each cycle sweeps only what was published or modified since the last run, so the tiers grow incrementally rather than being rebuilt from NVD every time.

The gold **load** step (`src/load/`) is a full, idempotent rebuild — it re-derives the whole warehouse from the current silver tier each run — and is decoupled from extraction, so it can run independently without hitting the NVD API.

Bronze lives in `data/bronze/`, silver in `data/silver/`; the generated (git-ignored) warehouse is `data/warehouse.duckdb`. The pre-migration path wrote three monolithic JSON stores under `data/processed/` — that path is **retired** (the stores were archived on the strangler cutover, issue 008) and survives only for reference and the test suite; it is described in the "Legacy JSON-store path (retired)" and "Pipeline Flow" sections below. See `docs/architecture.md` for the medallion design and rationale.

---

## How to Run

### Steady state (the default operating mode — issue 009)

Post-migration the normal incremental run is the **medallion flow**, end to end:

```
python -m src.pipeline
```

One cycle sweeps each feed's `[last_run, now]` window into **bronze**, derives **silver**
from just the bronze partitions that window touched (bounded per-partition writes),
rebuilds **gold** (the DuckDB star + marts) from silver into the live warehouse, and
**publishes** a fresh serving snapshot from the rebuilt marts (issue 129) — in sequence.
Every stage records one row to the runs ledger, and `last_run.txt` advances only after
gold is rebuilt, so an interruption (e.g. NVD persistently down — exit code 2) resumes
the same window rather than skipping data. Publish failure is contained: the cycle still
exits 0 (with a WARNING), the prior snapshot stays served (atomic `current` pointer), and
the next cycle re-publishes from the live warehouse. This supersedes the legacy JSON-store
path below, which is retired (the stores were archived on the strangler cutover, issue 008).

The CPE dictionary title harvest is deliberately **not** on this critical path — it is a
separate, rate-limited, resumable job driven off silver (see below).

#### Operations & recovery — the `last_run.txt` high-water mark

`data/last_run.txt` is the window *start* for the next cycle (`[last_run, now]`). How it
behaves under manual edits:

- **Re-running from an earlier date (move `last_run` back) is safe.** Every tier is
  idempotent: bronze is append-only (re-landing overlapping pages just adds part files),
  silver upserts **replace-if-newer by `cve_id`** (older/equal data can never downgrade a
  newer row), and gold is a full rebuild. The only cost is redundant fetching + a wider
  `build_silver_from_bronze(since=...)` read. **This is the correct way to backfill** a
  gap or reprocess a window.
- **Moving `last_run` *forward* skips data — do not do it to "catch up".** The interval
  `[old_last_run, new_last_run]` is never swept, so CVEs published in that gap never reach
  bronze/silver/gold. It is not corrupted and is recoverable (move `last_run` back over the
  gap and re-run), and the **modified feed** will re-land any gap CVE that is later
  modified — but a gap CVE that is never modified again stays missing until you deliberately
  backfill. Forward-jumping reduces completeness; it does not advance progress.
- **Mind an in-flight sweep cursor.** If an interrupted sweep left
  `data/bronze/sweep_<feed>.cursor.json`, `run_sweep` **resumes that cursor's pinned window
  and ignores the start derived from `last_run`** until that campaign completes. When
  repositioning `last_run`, let any in-flight sweep finish (or remove its cursor) first, or
  the edit won't take effect for that feed.

The runs ledger (`runs_ledger.duckdb`) is the source of truth for "what actually ran" —
query `last_run(stage=...)` / `coverage_over_time(...)` to confirm a window was covered
rather than trusting `last_run.txt` alone.

### Legacy JSON-store path (retired)

```
python -m src.pipeline.run_pipeline
```

The pre-migration flow: fetch all CVEs published or modified since the timestamp in `data/last_run.txt`, merge them with the existing JSON stores, and update all output files. No longer the default operating mode; kept for reference and the test suite. The store modules it drives still exist, but the production stores it reads/writes were archived in issue 008.

The fetch is **resumable and chunked** so a large or flaky window cannot lose progress (the NVD `modified` feed can be hundreds of thousands of records and the service throws frequent transient 503s / read-timeouts):

- The `[last_run, now]` window is split into date chunks of at most `PIPELINE_CHUNK_DAYS` (default 30; NVD caps a single query window at 120 days). `data/last_run.txt` advances **per completed chunk**, never mid-chunk.
- Within a chunk, each feed's pages are ingested into the stores in batches of `PIPELINE_PAGE_BATCH` pages (default 5). A durable cursor in `data/processed/fetch_state.json` records the per-feed page index and advances **only after** a batch is safely persisted.
- If a run aborts (e.g. NVD exhausts the retry budget), the cursor and `last_run` mark exactly what was durably ingested. Re-running **resumes** from there instead of restarting at page 0; re-ingesting the partial trailing batch is harmless because `bulk_update` dedupes by `cve_id` + newer timestamp. **No data is skipped and none is double-counted.**
- `window_end` is pinned once per campaign and reused across resumes, so NVD's `startIndex` paging stays stable.
- Request resilience: `_request_with_retry` retries transient 503/5xx/429 and network errors up to `NVD_MAX_ATTEMPTS` (default 8) with capped exponential backoff (`NVD_BACKOFF_CAP`, default 60s) and a `NVD_TIMEOUT`-second (default 90) read timeout.
- The CPE-title harvest is **off the ingest critical path by default** (`PIPELINE_HARVEST_TITLES=0`). It is best-effort enrichment, not core data, and running it inline gated the cursor/`last_run` advance behind thousands of slow, rate-limited per-name lookups — crippling whenever NVD mass-modifies its whole catalog (a tiny date window then returns ~all CVEs). With it off, a run does only fetch→transform→validate→store and advances promptly; titles are filled by the standalone `backfill_cpe_dictionary` job (below). Set `PIPELINE_HARVEST_TITLES=1` to restore the inline per-batch harvest.

To (re)build the DuckDB warehouse:

```
python -m src.load            # default: live warehouse from the silver Parquet tier
python -m src.load --scratch  # silver -> non-authoritative scratch warehouse
python -m src.load --legacy   # the retired JSON-store build (stores archived in 008)
```

This is a full rebuild — it re-derives every table inside a single transaction, then prints a row-count summary. Safe to run anytime; it never touches the NVD API. The default now reads silver (the legacy JSON-store path is `--legacy`, retired). The same silver gold rebuild runs as the final stage of `python -m src.pipeline`.

To populate CPE dictionary titles (driven off silver, no CVE re-fetch — issue 009):

```
python -m src.silver.harvest_dictionary [--limit N] [--batch-size N]
```

This harvests titles/deprecation for the distinct CPE `criteria` referenced in the silver `cpe_match` dataset and merges them into the silver dictionary Parquet (`data/silver/cpe_dictionary/data.parquet`). Bronze/silver preserve the raw `criteria`, so **no CVE re-fetch is needed** (unlike the retired `backfill_cpe_dictionary`, which re-fetched the CVE window to recover criteria).

Resilience (issue 009 hardening):
- **Run once, auto-chunked.** With no `--limit` a single run works through *all* remaining names in `--batch-size` chunks (default 200), persisting the dictionary Parquet after each chunk — so it's safe to interrupt and re-run (it skips names already in the dictionary and resumes). `--limit` optionally caps a run.
- **~8 retries per lookup.** Each name's CPE-API request is retried up to `NVD_MAX_ATTEMPTS` (default 8) with capped exponential backoff + `Retry-After`, so a *misfiring* server is ridden through, not given up on.
- **Run-spanning circuit breaker.** One `HarvestBreaker` is threaded through every chunk of a run, so when NVD is genuinely *down* the failure rate over its sliding window (`NVD_HARVEST_FAILURE_WINDOW` / `NVD_HARVEST_FAILURE_RATIO`) trips and the run stops instead of grinding through the remaining chunks for nothing. (Because the breaker spans the whole run, even a tiny `--batch-size` can't defeat it.) On a trip it raises `HarvestAborted`: everything harvested so far is persisted, a `dictionary_harvest` ledger row is recorded `failed` with resume context, and the CLI exits 2 (resumable, no traceback).

The harvest is rate-limited by the NVD CPE API (~50 req/30s with a key), so completing the whole dictionary is **ongoing operational work** run on its own schedule, not a one-shot.

> The legacy `python -m src.pipeline.backfill_cpe_dictionary` (re-fetched CVEs to recover criteria, wrote `cpe_dictionary_store.json`) is superseded by the silver-driven harvest above and retained only for the archived JSON stores.

### Logging

All entry points configure logging via `src/logging_config.py`: human-readable output to the console at `INFO` (override with the `LOG_LEVEL` env var) and a full `DEBUG` trail to `logs/pipeline.log` (rotating, 5 MB × 5 backups, git-ignored). The file captures every NVD request retry, rate-limit wait, connection reset/timeout, phase boundary, and harvest-progress checkpoint — the first place to look when a run misbehaves.

Failure modes are logged explicitly so a misbehaving run is diagnosable from the log alone:

- **Exhausted fetch retries** — `_request_with_retry` logs each retry (`WARNING`) and a final `giving up after N attempts` (`ERROR`).
- **Schema validation failure** — `_validate_output` logs `<store> schema validation failed for <cve_id>: <reason> — batch not written` (`ERROR`) before raising; the batch is not written.
- **Run abort** (any of the above propagating out of the chunk loop) — `run_pipeline` logs `pipeline run aborted; durable progress is preserved … re-run to resume` (`ERROR`, with traceback) then re-raises, so the operator sees the recovery path and the process exits non-zero.
- **CPE-title harvest** — per-name skips and the failure-rate breaker abort log `WARNING` (`harvest aborted …`, `CPE title harvest skipped …`, `backfill aborted early …`); never fatal to the core ingest.

---

## Pipeline Flow

### Medallion flow (current — `python -m src.pipeline`)

```
NVD API v2
  └─ bronze sweep (published + modified feeds)
        │  raw NVD pages landed verbatim, gzipped NDJSON
        ▼
  data/bronze/feed=<feed>/date=<YYYY-MM-DD>/*.ndjson.gz   (immutable replay log)
        │  build_silver_from_bronze(since=last_run)
        │  transform_batch: dedup by cve_id, replace-if-newer
        ▼
  data/silver/{cve,cpe_match,cvss,reference,cwe}/month=*/data.parquet
  data/silver/{kev,epss,cpe_dictionary,cwe_catalog}/…      (refreshed by their own jobs)
        │  python -m src.load  (run_from_silver: read_parquet + CREATE OR REPLACE, one txn)
        ▼
  data/warehouse.duckdb
        │  last_run.txt advances only after gold rebuilds
```

Each stage records one row to the runs ledger; the whole cycle is held under a per-stage
run lock (`StageLock("pipeline")`) so an overlapping second cycle exits 3 rather than
racing silver writes / the single-writer warehouse. The KEV/EPSS/CWE and CPE-dictionary
datasets are refreshed by their own decoupled jobs (see the Module Map), not this cycle.

### Legacy JSON-store flow (retired — `python -m src.pipeline.run_pipeline`)

The pre-migration path, kept for reference and the test suite; the production stores it
wrote were archived on the strangler cutover (issue 008).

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
                           (list: one record per version × scorer)
                                        ▼
                         CVEStore.bulk_update()
                           (one load + one atomic save)
                                        ▼
                      data/processed/cve_store.json
                      data/processed/cpe_store.json
                      data/processed/cvss_store.json
                      data/processed/checkpoint.json
                      data/last_run.txt
                                        │
                         _harvest_cpe_titles()  (opt-in; OFF by default —
                           PIPELINE_HARVEST_TITLES=1. NVD CPE API: titles/
                           deprecation for newly-seen CPE names only)
                                        ▼
                      data/processed/cpe_dictionary_store.json
```

The retired warehouse load (`python -m src.load --legacy`) reads those JSON stores:

```
data/processed/*.json
        │
   python -m src.load
        │  (DuckDB read_json_auto + CREATE OR REPLACE, single transaction)
        ▼
data/warehouse.duckdb
   core star:  cve_fact · date_dim · cpe_dim · cwe_dim · cvss_dim · kev_dim
               cve_cpe_bridge · cve_cwe_bridge · cve_reference_bridge · cve_cvss_bridge
   marts:      cvss_methodology_mart · severity_trends_mart · exploitability_mart
               vendor_risk_mart · weakness_mart · remediation_mart · cve_catalog_mart
```

---

## Module Map

| Module | Responsibility |
|--------|---------------|
| `src/extract/cve_api.py` | Fetches published and modified CVEs from NVD API v2 with pagination and retry/backoff; extracts `descriptions`, `references`, `cwe`, `configurations`, `metrics`, and the NVD `vuln_status` / `source_identifier` from each raw entry via `_transform_cve()`. `iter_published_pages` / `iter_modified_pages` are **resumable page generators** (accept a `start_index`, yield `(transformed_cves, next_index, total)`); `fetch_published_cves` / `fetch_modified_cves` are whole-window convenience wrappers over them. `_request_with_retry` retries transient 503/5xx/429 + network errors with capped exponential backoff. `_clean_description()` folds whitespace artifacts and Unicode punctuation (smart quotes, en/em dashes, non-breaking hyphen, ellipsis) to ASCII |
| `src/extract/cpe_dictionary.py` | NVD CPE dictionary client. `harvest_cpe_names(names, *, breaker=None)` looks up titles + deprecation from the CPE API (`/cpes/2.0`) for a list of CPE names (referenced-only), reusing `_request_with_retry` (up to `NVD_MAX_ATTEMPTS`, default 8) and the shared `NVD_API_KEY`; runs on a `NVD_HARVEST_WORKERS`-wide thread pool. A single failed name is skipped, but a **sliding-window failure-rate circuit breaker** (`HarvestBreaker`; `NVD_HARVEST_FAILURE_WINDOW` / `NVD_HARVEST_FAILURE_RATIO`) aborts fast when NVD is down (vs. flaky). Passing a shared `HarvestBreaker` makes the breaker **span successive batches** so a chunked multi-batch run stops on a persistent outage regardless of batch size (issue 009); omitting it uses a fresh per-call breaker. On abort it raises `HarvestAborted`, which carries the partial `name → {title, deprecated}` map gathered before the trip so the caller can still persist it (no wasted successes). Pure HTTP + parsing; returns `name → {title, deprecated}` on normal completion |
| `src/transform/merger.py` | Deduplicates CVEs from both feeds; keeps the record with the newer timestamp |
| `src/transform/cpe_extractor.py` | `extract_cpes()` walks `configurations → nodes → cpeMatch` and returns one record per vulnerable match: the `criteria` string, the four version-window bounds, and the `vulnerable` flag |
| `src/transform/normalizer.py` | Parses CPE 2.3 strings into structured dicts; applies normalization rules |
| `src/transform/cvss_extractor.py` | `extract_cvss()` returns a list of CVSS records (one per version × scorer) across v2/v3.0/v3.1/v4.0; `select_headline_cvss()` is the pure Primary/newest headline selector |
| `src/transform/reference_extractor.py` | `extract_references()` maps raw NVD reference dicts to `{url, source, tags}` records, dropping url-less entries and defaulting `source` to `None` / `tags` to `[]` |
| `src/store/cve_store.py` | `CVEStore` class with `append`, `replace`, and `bulk_update` operations; `StoreBackend` protocol |
| `src/store/backends.py` | `FilesystemBackend` (atomic writes, checkpoint) and `InMemoryBackend` (test double) |
| `src/store/cpe_dictionary_store.py` | `CPEDictionaryStore` — file-backed, upsert-by-`cpe_name` persistence for harvested CPE titles/deprecation (schema-validated, atomic write). `to_dictionary_record()` attaches the 8 normalized identity fields so the warehouse joins by `cpe_key`; `known_names()` is the harvest skip-list |
| `src/pipeline/run_pipeline.py` | Orchestrates the full pipeline; exposes `run_pipeline`, `append_new_cve_to_stores`, `replace_modified_cve`. Drives the **resumable chunked fetch**: `_new_chunk_state`/`_advance_chunk` walk the date chunks, `_drain_feed` pages a feed from its persisted cursor and ingests in batches, `_ingest_batch` does transform→validate→`bulk_update`, and `_load`/`_save`/`_clear_fetch_state` manage `fetch_state.json`. `_build_cpe_records()` normalizes and **deduplicates** a CVE's CPEs (distinct raw strings can collapse to identical normalized rows). `_harvest_cpe_titles()` is the referenced-only CPE dictionary harvest (best-effort, per batch; only newly-seen names, never on the offline path), gated behind `HARVEST_TITLES` (env `PIPELINE_HARVEST_TITLES`, **default off** — kept off the critical path; `backfill_cpe_dictionary` is the normal title path) |
| `src/load/run_load.py` | `load_warehouse_from_silver(con, silver_dir)` runs `build_star_from_silver` (schema_silver.sql) then `build_marts` (marts.sql) in a single transaction (the primary gold build); `run_from_silver()` connects to the on-disk warehouse. Marts are **gold-tier** — they read the silver-fed KEV/EPSS/CWE enrichment, so `load_warehouse` (the retired JSON build) runs `build_star` **only, no marts**. `STAR_TABLES` / `MART_VIEWS` / `TABLES` name the built objects. `__main__.py` is the `python -m src.load` CLI |
| `src/load/schema.sql` | Declarative core star build: `cve_fact`, `date_dim`, `cpe_dim`, `cwe_dim`, `cvss_dim`, and the four bridges via DuckDB `read_json_auto`. `cpe_dim` LEFT JOINs the persisted CPE dictionary (`read_json` with explicit `columns` + `format='array'`, so an empty `[]` store still types) to add `cpe_title` / `is_deprecated`. Sparse enrichment columns (`vuln_status`/`source_identifier`/`first_ingested`, reference `source`/`tags`, `cwe_type`) are `TRY_CAST`/`CAST` to VARCHAR / VARCHAR[] so an all-NULL/all-empty column inferred as JSON still loads |
| `src/load/marts.sql` | Derived marts layer (thin `CREATE OR REPLACE … AS SELECT` projections off the star): `cvss_methodology_mart`, `severity_trends_mart`, `exploitability_mart`, `vendor_risk_mart`, the three enrichment-driven marts `weakness_mart` (per cwe_id × year), `remediation_mart` (patch-backlog cohorts + KEV-overdue measure), `cve_catalog_mart` (wide one-row-per-CVE serving table with `cwe_ids`/`top_vendors` LIST columns), plus the four serving marts (issues 118–121): `product_lookup_mart` (per vendor×product×CVE×version-window "is my version affected?" table), `kev_deadline_mart` (per-KEV-CVE remediation worklist; `days_until_due`/`is_overdue` vs CURRENT_DATE), `recent_activity_mart` (trailing-window new/modified feed; window is a substitutable `{{RECENT_WINDOW_DAYS}}` constant rendered by `build_marts`), and `headline_stats_mart` (single-row site KPIs + freshness), plus `product_index_mart` (issue 138: per distinct vendor×product with `cve_count`/`kev_cve_count`, the `/products/suggest` autocomplete index). All but the first four read silver-fed KEV/EPSS/CWE enrichment, so they build only on the silver/gold path |
| `src/load/schema_silver.sql` | The silver-reading twin of `schema.sql` (issue 007): same star shape / md5 keys via `read_parquet` of the silver tier instead of `read_json_auto`. `run_load.run_from_silver(db_path=)` builds it into the given warehouse (default **scratch**). Since issue 009, `python -m src.load` (no flag) builds silver -> **live**; `--scratch` -> scratch; `--legacy` is the retired JSON-store build |
| `src/silver/from_bronze.py` | `build_silver_from_bronze()` (issue 008): rebuild silver from the immutable bronze NDJSON, offline — globs bronze parts, runs `transform_batch` + `write_silver`, flushes every N files, ensures an (empty) CPE dictionary Parquet exists. `python -m src.silver.from_bronze` CLI; ledger stage `silver_from_bronze`. `since=`/`--since` (issue 009) restricts the read to bronze `date=` partitions on or after a date — the bounded steady-state path; `iter_bronze_parts(since=)` does the filtering |
| `src/pipeline/steady_state.py` | `run_steady_state()` (issues 009, 129): the **default operating mode** — one incremental medallion cycle, bronze sweep -> `build_silver_from_bronze(since=last_run)` -> `run_from_silver(db_path=live)` -> `publish_snapshot(warehouse=live)`, in sequence, each stage to the runs ledger; advances `last_run` only after gold (so an abort resumes), **before** publish. Publish failure is contained: exit stays 0 with a WARNING, prior snapshot stays served, next cycle retries; the cycle's publish holds the `publish` stage lock so it never overlaps a standalone `python -m src.publish`. `python -m src.pipeline` CLI; `CircuitOpen` -> exit 2 (resumable). Gold step recorded under stage `gold_load`, publish under `publish` |
| `src/silver/harvest_dictionary.py` | `harvest_dictionary()` (issue 009): CPE dictionary title harvest **driven off silver `criteria`** (no CVE re-fetch). `read_silver_criteria` = `SELECT DISTINCT criteria` over the `cpe_match` Parquet; skips names already in the silver dictionary Parquet; **runs once, auto-chunked** in `batch_size` chunks (no `--limit` needed), persisting per chunk (resumable) via `write_cpe_dictionary`; threads one shared `HarvestBreaker` through every chunk so a persistent outage stops the run (8 retries/lookup ride through a misfiring server); records ledger stage `dictionary_harvest`. `python -m src.silver.harvest_dictionary` CLI (`--limit`/`--batch-size`); `HarvestAborted` -> exit 2. Supersedes `backfill_cpe_dictionary` |
| `src/extract/kev_feed.py` + `src/silver/kev.py` + `src/silver/refresh_kev.py` | CISA KEV slice (issue 001). Client `fetch_kev_catalog` pulls the single bulk `known_exploited_vulnerabilities.json` (URL env `CISA_KEV_URL`) and yields flat per-CVE records (signals + descriptive text); pure HTTP, reuses `_request_with_retry`, no breaker. `write_kev` persists a typed-even-if-empty atomic `data/silver/kev/data.parquet`. `refresh_kev()` = fetch → write → one `kev_refresh` ledger row (full-snapshot replace, idempotent); `python -m src.silver.refresh_kev` CLI. Gold folds `is_kev`/`kev_date_added`/`kev_due_date`/`known_ransomware_use` onto `cve_fact` + builds `kev_dim` (descriptive text) |
| `src/extract/epss_feed.py` + `src/silver/epss.py` + `src/silver/refresh_epss.py` | EPSS slice (issue 002). Client `fetch_epss_scores` downloads + gunzips the daily `epss_scores-current.csv.gz` (URL env `EPSS_FEED_URL`), skips the model/score-date comment header, yields `{cve_id, epss_score, epss_percentile, score_date}`. `write_epss` stages all ~345k scores via `bulk_insert` (NDJSON) then filters to CVE ids **already in silver** with a **SQL semi-join** against the `cve` partitions (referenced-only, no Python set), latest snapshot only, typed atomic `data/silver/epss/data.parquet`. `refresh_epss()` records `epss_refresh` and is **stage-locked**; `python -m src.silver.refresh_epss` CLI. End-to-end ~33 s (was ~3.2 h on the old row-by-row write). Gold folds `epss_score`/`epss_percentile`/`epss_score_date` onto `cve_fact` |
| `src/silver/bulk_dictionary.py` + `src/silver/refresh_dictionary.py` + `src/silver/cpe_dictionary.py` | Bulk CPE dictionary path (issue 009 follow-up). `bulk_dictionary` = one-time **download** (whole `/cpes/2.0`, ~180 pages, resumable per landed page) into `data/silver/cpe_dictionary_full/`, then **resolve** silver `criteria` locally (cpeMatchString-like wildcard match, zero API calls) merged into `data/silver/cpe_dictionary/data.parquet` by `write_cpe_dictionary` (via `bulk_insert`). `refresh_dictionary` = incremental: fetch entries NVD modified since `refresh_state.json` (`lastModStartDate`, 115-day chunks), land `updates-*.parquet` (override pages per `cpe_name`), re-resolve **only the touched `(vendor,product)` buckets** — `load_full_index(only_keys=…)` SQL-filters via `split_part`, and candidates are narrowed to those buckets so the ~90k never-matching criteria aren't re-attempted. Ledger stages `dictionary_bulk_download`/`dictionary_resolve`/`dictionary_refresh`; both CLIs **stage-locked** (`dictionary_bulk` / `dictionary_refresh`); exit 2 resumable, exit 3 already-running |
| `src/extract/cwe_catalog.py` + `src/silver/cwe_catalog.py` + `src/silver/refresh_cwe.py` | MITRE CWE catalog slice (issue 003). Client `fetch_cwe_catalog` downloads the CWE list CSV (URL env `CWE_CATALOG_URL`), strips the BOM, normalizes MITRE's bare numeric id to `CWE-<n>`, yields `{cwe_id, name, abstraction, description}` (flat only; relationship graph out of scope). `write_cwe_catalog` persists a typed atomic `data/silver/cwe_catalog/data.parquet`. `refresh_cwe()` records `cwe_refresh`; `python -m src.silver.refresh_cwe` CLI. Gold enriches `cwe_dim` with `cwe_name`/`abstraction`/`description` (LEFT JOIN; un-catalogued ids keep NULL) |
| `src/migrate/checkpoint.py` | `read_checkpoint()` → typed `Checkpoint(total_cves, total_cpes, total_cvss, last_updated_at)` from `data/processed/checkpoint.json` — the migration validation oracle |
| `src/migrate/validate.py` | `validate_migration()` (issue 008): builds scratch gold alongside the live warehouse, then `check_counts` (star vs checkpoint totals: `cve_fact`/`cve_cpe_bridge`/`cve_cvss_bridge`) and `spot_check_md5` (live warehouse ATTACHed read-only; key parity per dim). `mode="exact"` requires exact count parity; `mode="superset"` (CLI `--allow-superset`) accepts a fresher non-lossy superset (counts ≥ checkpoint, every live CVE still present, keys match) — used when bronze was swept after the checkpoint. Returns a `ValidationReport` whose `.passed` gates cutover |
| `src/migrate/cutover.py` | `promote(report, …, confirm=True)` (issue 008): on a passing report + explicit confirm, `archive_legacy_stores` moves the JSON stores into `data/archive/processed-<ts>/` (retained, not deleted) then atomically swaps the scratch warehouse into the live path. `CutoverBlocked` / `CutoverNotConfirmed` guard the gates |
| `src/migrate/lineage.py` | `demonstrate_lineage()` (issue 008): wipe silver, rebuild silver←bronze and gold←silver (optionally fold in the legacy union), offline. `python -m src.migrate {validate,lineage,promote}` is the harness CLI. See `docs/lineage.md` |
| `src/silver/bulk_insert.py` | `bulk_insert(con, table, schema, rows)` — fast NULL-safe bulk load into DuckDB. Streams rows to a temp **NDJSON** file and ingests via `read_json` (~15k rows/s) instead of `executemany` (~33 rows/s, was the hours-long bottleneck). JSON chosen over CSV so `None` → SQL `NULL` stays distinct from `""` (the **null-not-sentinel** rule); embedded commas/quotes need no escaping. Used by `write_epss` / `write_cpe_dictionary` |
| `src/ledger/stage_lock.py` | `StageLock(stage)` — per-stage cross-process run lock (the "never a second run of the same job" guard). Atomic `os.open(O_CREAT\|O_EXCL)` lockfile `data/locks/<stage>.lock` (pid+host+start); a live holder → `StageAlreadyRunning` (CLI exit 3), a crashed holder's lock is detected stale (pid-liveness) and reclaimed; released on context exit incl. exception. Wraps every refresh + `bulk_dictionary` `main()` (injectable via `main(lock=…)` for tests) |
| `src/config/config.py` | Constants: `OUTPUT_DIR`, `BRONZE_DIR`, `SILVER_DIR`, `LAST_RUN_FILE`, `LEDGER_DB`, `LOCK_DIR`, `API_URL`, `API_KEY` |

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
    {"url": "https://github.com/Hwwg/cve/issues/14", "source": "cna@vuldb.com", "tags": ["Exploit", "Third Party Advisory"]}
  ],
  "cwe": [{"cwe_id": "CWE-266", "type": "Primary"}, {"cwe_id": "CWE-285", "type": "Secondary"}],
  "vuln_status": "Analyzed",
  "source_identifier": "nvd@nist.gov",
  "first_ingested": "2026-06-05T12:00:00+00:00"
}
```

- `descriptions` — English description string extracted from the NVD `descriptions` array.
- `references` — array of `{url, source, tags}` records; `source` is the contributing NVD source (`null` when absent) and `tags` classifies the link (`Patch` / `Exploit` / `Vendor Advisory` / ...). `source` is `null` and `tags` `[]` on records migrated before this tracking shipped. `[]` when none.
- `cwe` — array of `{cwe_id, type}` records (e.g. `{"cwe_id": "CWE-79", "type": "Primary"}`); `type` is the weakness-level assignment confidence (Primary/Secondary), `null` on records migrated before this tracking shipped. `[]` when none.
- `last_modified` — present only when the CVE has been modified after initial publication.
- `vuln_status` / `source_identifier` — NVD analysis state (Analyzed / Awaiting Analysis / Modified / Rejected) and reporting source; carried straight from the API. `NULL` on records ingested before this tracking shipped.
- `first_ingested` — **set-once** ingestion timestamp, stamped by `CVEStore` on first append and never overwritten by a later (newer) replacement. `NULL` on pre-existing records until they are next re-seen.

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
  "target_hardware": "ANY",
  "version_start_including": "2.0.0",
  "version_start_excluding": null,
  "version_end_including": null,
  "version_end_excluding": "2.1.12",
  "is_vulnerable": true
}
```

CVEs with no extractable CPE data have no entry in the CPE store.

- The 8 identity fields (`part`…`target_hardware`) are the normalized CPE 2.3 tokens and form the `cpe_dim` hash key.
- `version_start_including` / `version_start_excluding` / `version_end_including` / `version_end_excluding` — the affected-version window from the NVD `cpeMatch` (camelCase in the API); `null` (never a sentinel) when the match pins a single version. These live on `cve_cpe_bridge`, not `cpe_dim`.
- `is_vulnerable` — the match's `vulnerable` flag. Only vulnerable matches are stored (the existing rule), so this is currently always `true`; it rides on the bridge for completeness.

### `data/processed/cvss_store.json`

Array of CVSS records, **multiple per CVE** — one per (CVSS version × scorer type),
across v2.0 / v3.0 / v3.1 / v4.0 and Primary / Secondary:

```json
{
  "cve_id": "CVE-2025-13118",
  "cvss_version": "3.1",
  "source_type": "Primary",
  "source_identifier": "nvd@nist.gov",
  "vector_string": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
  "attack_vector": "NETWORK",
  "attack_complexity": "LOW",
  "privileges_required": "LOW",
  "user_interaction": "NONE",
  "scope": "UNCHANGED",
  "confidentiality_impact": "LOW",
  "integrity_impact": "NONE",
  "availability_impact": "NONE",
  "base_severity": "MEDIUM",
  "base_score": 4.3,
  "exploitability_score": 2.8,
  "impact_score": 1.4
}
```

- A CVE with no CVSS metrics at all contributes **no** rows (it is not null-filled).
- Missing dimensions are JSON `null`, never a `"NULL"` sentinel. Version-specific
  gaps (e.g. v2.0 has no `scope`/`user_interaction`; v4.0 has no
  `exploitability_score`/`impact_score`) are `null`.
- All of a CVE's rows are replaced together when a newer modified-CVE version arrives.
- **Offline-snapshot note:** the multi-version model shipped after the accumulated
  old-shape store (single v3.1 row per CVE) could no longer be upgraded in place
  (it lacked version/vector/scorer). The committed store was rebuilt from the local
  raw NVD feeds, which only overlap a subset of the accumulated CVEs — hence the lower
  count (99). A live pipeline run repopulates full multi-version coverage from NVD.

### `data/processed/cpe_dictionary_store.json`

Array of harvested CPE dictionary entries — slow-changing reference data, **referenced-only** (just the CPE names seen on stored CVEs, never the full NVD dictionary). Keyed by the full `cpe_name`; each entry also carries the 8 normalized identity fields so the warehouse can recompute the `cpe_dim` `cpe_key` and join titles on in pure SQL:

```json
{
  "cpe_name": "cpe:2.3:a:apache:syncope:*:*:*:*:*:*:*:*",
  "part": "APPLICATION",
  "vendor": "apache",
  "product": "syncope",
  "version": "ANY",
  "update": "ANY",
  "edition": "ANY",
  "target_software": "ANY",
  "target_hardware": "ANY",
  "title": "Apache Syncope",
  "is_deprecated": false
}
```

- Harvested **pipeline-triggered**: each run looks up only the newly-seen CPE names (those not already in the store) via the NVD CPE API and upserts them by `cpe_name`. Best-effort — a dictionary API failure never fails the core ingest, and the warehouse load only **reads** this store (no API calls).
- `title` is the English dictionary title (`null` when the entry has none); `is_deprecated` is the CPE's deprecation flag.
- Ships as `[]` and fills incrementally as CVEs are ingested, so `cpe_dim.cpe_title` / `is_deprecated` are `NULL` until a product's CPE name is first harvested.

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

### `data/processed/fetch_state.json`

Transient (git-ignored) in-flight fetch cursor, present **only while a run is mid-window**. Records the pinned `window_start`/`window_end`, the current `chunk_start`/`chunk_end`, and each feed's page index + done flag. Written atomically after every persisted batch; **deleted** once the whole window completes. Its presence at startup means the previous run was interrupted — the next run resumes from it rather than restarting. `last_run.txt` (advanced per completed chunk) is the coarse high-water mark; `fetch_state.json` is the fine within-chunk resume point.

### `data/last_run.txt`

ISO 8601 timestamp of the last completed pipeline run. Used as the `pubStartDate` / `lastModStartDate` window for the next run. Advanced per completed date chunk, so it never moves past data not yet durably in the stores.

---

## Data Warehouse

`python -m src.load` builds a **two-layer** DuckDB warehouse at `data/warehouse.duckdb` for analytical / research SQL: a single-fact **core star** (source of truth) plus a derived **marts layer** (thin projections, one per analytical goal). The build is **SQL-first**: the primary path reads the **silver Parquet tier** via `read_parquet` (`src/load/schema_silver.sql` + `src/load/marts.sql`), and every object is a `CREATE OR REPLACE … AS SELECT`. The star and marts build in **one transaction**, so a mid-load failure rolls back to the prior good warehouse. It is a **full, idempotent rebuild** each run — silver already holds the deduped current state, so 20K rows rebuild in well under a second (and this scales to ~full-NVD before rebuild time becomes a concern). Table naming uses the suffix convention `*_fact` / `*_dim` / `*_bridge`, and the marts mirror it with `*_mart`. (The retired legacy JSON build, `schema.sql` via `read_json_auto`, produces the **core star only** — the marts are gold-tier, depending on silver-fed enrichment.)

> The full enriched model has landed: multi-version CVSS, `vuln_status`/`source_identifier`/set-once `first_ingested` (+ `severity_trends_mart`), CPE version ranges (`cve_cpe_bridge` windows + `is_vulnerable`), `cwe_type` (Primary/Secondary on `cve_cwe_bridge`), reference source/tags (+ `has_patch_ref`/`has_exploit_ref`/`has_vendor_advisory`/`reference_count` + `exploitability_mart`), and CPE dictionary titles/deprecation on `cpe_dim` (+ `vendor_risk_mart`). **KEV/EPSS/CWE enrichment (issues 001–006):** CISA KEV + EPSS signals folded onto `cve_fact`, a `kev_dim` (descriptive text), an enriched `cwe_dim` (readable name/abstraction/description), and three new marts — `weakness_mart`, `remediation_mart`, `cve_catalog_mart`. See `issues/prd.md`.

### Core star schema

```
cve_fact            -- grain: 1 row per CVE (from cve_store)
  cve_id (PK), published_date_key → date_dim, last_modified_date_key → date_dim,
  first_ingested_date_key → date_dim (NULL until a CVE is re-seen after first-ingested
  tracking shipped), vuln_status, source_identifier, is_rejected (derived from status),
  description, product_count, cwe_count, reference_count, has_patch_ref,
  has_exploit_ref, has_vendor_advisory (derived from reference tags at build time),
  and the headline CVSS measures folded in from the Primary/newest selection:
  base_score, base_severity, attack_vector, attack_complexity, privileges_required,
  user_interaction (NULL when no Primary),
  KEV signals folded from silver: is_kev, kev_date_added, kev_due_date (raw DATEs),
  known_ransomware_use; EPSS signals: epss_score, epss_percentile, epss_score_date
  (all NULL/FALSE when the CVE is absent from the KEV/EPSS feed, never dropped),
  and the Secondary (CNA/vendor) CVSS folded in BESIDE the NVD headline (issue 158):
  secondary_base_score, secondary_base_severity, secondary_cvss_version,
  secondary_source_identifier, secondary_scorer_count (0, not NULL — it is a count),
  plus score_provenance ('NVD' / 'SECONDARY_ONLY' / 'NONE') and the retrieval pair
  effective_base_severity / effective_base_score (COALESCE of the headline then the
  secondary — see "Measures vs retrieval" below)
date_dim            -- 1 row per calendar day, generated gap-free across the data span
  date_key (PK, YYYYMMDD), full_date, year, quarter, month, month_name, day,
  day_of_week, is_weekend
cpe_dim             -- deduped affected products
  cpe_key (PK = md5 of the 8 CPE fields), part, vendor, product, version,
  update, edition, target_software, target_hardware,
  cpe_title, is_deprecated (joined from the CPE dictionary store; NULL when a
  product has not been harvested yet)
cwe_dim             -- distinct CWE ids (cwe_id PK, e.g. 'CWE-79'), enriched from the
  MITRE CWE catalog: cwe_name, abstraction, description (NULL for ids absent from the
  catalog, e.g. NVD-CWE-noinfo)
kev_dim             -- CISA KEV descriptive text, keyed by cve_id (subset of cve_fact:
  only known-exploited CVEs): vulnerability_name, short_description, required_action
cvss_dim            -- distinct CVSS profiles (cvss_key PK = md5 of version+vector)
  cvss_version, vector_string, attack_vector, attack_complexity,
  privileges_required, user_interaction, scope, confidentiality/integrity/
  availability_impact, base_severity, base_score, exploitability_score, impact_score
cve_cpe_bridge(cve_id, cpe_key, version_start_including, version_start_excluding,
               version_end_including, version_end_excluding, is_vulnerable)
                                          -- many-to-many CVE ↔ product + version window
cve_cwe_bridge(cve_id, cwe_id, cwe_type)  -- many-to-many CVE ↔ CWE (+ Primary/Secondary)
cve_reference_bridge(cve_id, url, source, tags)
                                          -- one row per reference (tags = VARCHAR[] LIST)
cve_cvss_bridge(cve_id, cvss_key, source_type, source_identifier)
                                          -- every version × scorer score per CVE
```

### Modeling rules

- **`cve_fact` always has one row per CVE**, including CVEs with no CPE (~58%) and no CVSS (~14%). It is derived from `cve_store` (the authoritative entity list), CVSS folded in via `LEFT JOIN`. `product_count` / `cwe_count` are additive breadth measures so a CVE can be ranked without joining the bridges.
- **Missing data is `NULL`, never a sentinel.** Aggregates over the float `base_score` (`AVG`, `MIN`, percentiles) ignore the NULL rows automatically; `COUNT(base_score)` vs `COUNT(*)` gives scored-coverage for free. Apply `COALESCE(base_severity, 'UNKNOWN')` **at query time** for a labeled bucket.
- **`date_dim` is one-row-per-day**, not per-CVE: many CVEs sharing a date all reference the same day row. `published`, `last_modified`, and `first_ingested` are a role-playing dimension (three FKs into the same `date_dim`); the calendar spans all three. `first_ingested` is **set-once** in `CVEStore` — stamped on first append, never overwritten by a later (newer) replacement.
- **Keys:** natural where clean (`cwe_id`, `date_key`); a deterministic md5 hash only for `cpe_dim`, recomputed identically in the bridge so no join-back is needed.
- **Version windows live on `cve_cpe_bridge`, not `cpe_dim`.** A product shared across CVEs (or appearing with different affected ranges) is still one `cpe_dim` row but many bridge rows, each carrying its own `version_start/end_including/excluding` + `is_vulnerable`, so dedup is unaffected and "which versions of product X are vulnerable" is answerable.
- **Measures vs retrieval (issue 158).** "What has NVD rated critical?" and "what *is* critical?" are different questions, and the warehouse answers them with different columns. **Aggregate marts** (`severity_trends_mart`, `remediation_mart`, `headline_stats_mart`) read `base_severity` / `base_score` — NVD's own Primary rating — because a measure whose definition moves is worthless for a trend, and every published KPI must keep its value. **Row-grain serving marts** (`cve_catalog_mart`, `product_lookup_mart`, `kev_deadline_mart`, `recent_activity_mart`) additionally carry `effective_base_severity` / `effective_base_score` + `score_provenance`, and that is what filters, search and the notable-activity gate read. Filtering NVD-only hid 8,793 CRITICAL CVEs — 85 of them in CISA KEV, 14 with confirmed ransomware use — which is the wrong direction for a triage console to fail in. `effective_*` is a `COALESCE`, never a "pick the highest": where NVD has ruled, NVD's number stands, and `score_provenance` on every row keeps attribution intact.
- References are exploded into `cve_reference_bridge` (one row per url), each carrying its `source` and a `tags` LIST (`VARCHAR[]`). The common "is there a patch/exploit/advisory" booleans (`has_patch_ref` / `has_exploit_ref` / `has_vendor_advisory`) and `reference_count` are derived from those tags onto `cve_fact` at build time. FK constraints and manual indexes are intentionally omitted (columnar engine + clean derivation make them redundant).

### Marts layer

`marts.sql` is the derived layer — thin `CREATE OR REPLACE … AS SELECT` projections off the star, one per analytical goal, rebuilt in the same transaction. Built: **`cvss_methodology_mart`** (one row per version × scorer with coverage + average score composition), **`severity_trends_mart`** (one row per published year × month × headline severity, with `cve_count` + `avg_base_score`; unscored CVEs keep a NULL-severity row so volume is never truncated), **`exploitability_mart`** (one row per headline `attack_vector` × `has_exploit_ref` × `has_patch_ref` with `cve_count` + `avg_base_score`; the NULL-attack-vector cohort is kept so coverage gaps stay visible), and **`vendor_risk_mart`** (one row per `vendor` × `product` with `cpe_title`, `is_deprecated`, distinct `cve_count`, `avg`/`max_base_score`, and `ranged_cve_count` — the count of affected CVEs that pin a version window, so the mart is richer where the CPE ranges are present).

The three enrichment-driven marts (issues 004–006) serve the frontend and read the silver-fed KEV/EPSS/CWE enrichment, so they are **gold-tier** (built only on the silver-reading path): **`weakness_mart`** (one row per `cwe_id` × publication year — `cve_count`, `avg`/`max_base_score`, `kev_share`, `avg_epss_score`, `exploit_ref_share`, plus the readable `cwe_name`/`abstraction`; un-catalogued CWE ids and NULL-signal CVEs are kept), **`remediation_mart`** (one row per published month × `base_severity` × `has_patch_ref` × `has_vendor_advisory` — volume + `avg_base_score`, plus `kev_overdue_no_patch`, the count of CVEs in KEV past their `kev_due_date` with no patch reference, evaluated vs `CURRENT_DATE`), and **`cve_catalog_mart`** (the wide one-row-per-CVE serving table for the frontend's search/list/detail pages — severity/vector/flags/counts + KEV/EPSS signals + KEV descriptive text + a primary CWE, a real-DATE `published_date` resolved beside `published_date_key` (issue 147) so no consumer slices the YYYYMMDD key, and two DuckDB LIST columns `cwe_ids` / `top_vendors` for chip rendering; a CVE with no CWE/CPE gets EMPTY lists, never dropped). The harness is `build_marts` / `MART_VIEWS` in `run_load.py`.

Four **serving marts** (issues 118–121) back the read API / dashboards, also gold-tier: **`product_lookup_mart`** (one row per `vendor` × `product` × `version` × `cve_id` × version window over `cve_cpe_bridge` → `cpe_dim` → `cve_fact` — the "is my version of product X affected?" table, carrying the pinned `version` token + the four version-range bounds verbatim + `cpe_title` + headline score/severity + `is_kev`/`epss_score`/`has_patch_ref` + `published_year`; "is version X affected" is a query-time check), **`kev_deadline_mart`** (one row per KEV CVE — `days_until_due`/`is_overdue` vs `CURRENT_DATE` at rebuild, ransomware use, severity/score, EPSS + the ordinal `epss_band` cut at 0.90/0.50/0.10 (issue 146; NULL when unscored), patch flag, and the KEV descriptive text; the vuln-manager worklist, ordered ransomware-first like the endpoint that serves it), **`recent_activity_mart`** (one row per CVE published or last-modified inside a trailing window — default 30 days, a substitutable `{{RECENT_WINDOW_DAYS}}` constant rendered by `build_marts` — with an `activity_kind` of `new` vs `modified` + severity/vector + KEV/EPSS signals; the console's recent-activity feed, whose mass-modify suppression and two-strand shaping happen at request time in the serve layer — issue 144 — so this mart stays the raw window), and **`headline_stats_mart`** (a single wide row of site KPIs: total CVEs, per-severity-bucket counts with an explicit unscored bucket — split by issue 158 into `secondary_only_count` (no NVD score but a CNA/vendor one) and `no_score_anywhere_count`, which reconcile with `unscored_count` so the existing bucket keeps both its meaning and its value — KEV + KEV-overdue + KEV-unpatched counts (issue 146 headlines the last of the three — the backlog that can move), patch-reference and scored-coverage shares, and freshness marks `max_published_date` / `epss_score_date`). Rebuild-time-relative measures are evaluated vs `CURRENT_DATE` at build, consistent with `remediation_mart`. A fifth serving mart (issue 138), **`product_index_mart`** (one row per distinct `vendor` × `product` off `product_lookup_mart`, with `cve_count` / `kev_cve_count` of DISTINCT CVEs), backs the `/products/suggest` autocomplete so keystroke-cadence queries never scan the big lookup mart.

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

Source: the `metrics.cvssMetricV40` / `cvssMetricV31` / `cvssMetricV30` / `cvssMetricV2`
arrays in the NVD API response. `extract_cvss(cve)` returns a **list** — one record per
(version × scorer) — folding the version-specific field names into one canonical shape
(v2's `accessVector`/`accessComplexity` → `attack_vector`/`attack_complexity`; v4's
`vuln*Impact` → the impact fields; v2's entry-level `baseSeverity`). Missing fields are
`None` (NULL). A CVE with no metrics yields `[]`.

`select_headline_cvss(records)` is a **pure** function that picks the single headline
record folded onto `cve_fact`: the **Primary** scorer, preferring the newest version
(v4.0 → v3.1 → v3.0 → v2.0), or `None` when no Primary exists (no Secondary fallback).
The same rule is mirrored in SQL in `schema.sql`'s `headline_cvss` build step.

`select_secondary_cvss(records)` (issue 158) is its twin for the **Secondary** (CNA /
vendor / ADP) scorer, folded onto `cve_fact` **alongside** the headline rather than as a
fallback to it: newest version, then the **highest** base score (under-reporting risk is
the worse error on a triage console), then `source_identifier` — a total order, so the
rebuild is deterministic. Mirrored in SQL by `schema_silver.sql`'s `secondary_cvss` step.
Keeping the two folds separate is deliberate: `base_score` / `base_severity` stay strictly
"what NVD says", so no published severity number changes meaning, and `score_provenance`
carries the distinction instead.

Fields per record: `cve_id`, `cvss_version`, `source_type`, `source_identifier`,
`vector_string`, `attack_vector`, `attack_complexity`, `privileges_required`,
`user_interaction`, `scope`, `confidentiality_impact`, `integrity_impact`,
`availability_impact`, `base_severity`, `base_score`, `exploitability_score`,
`impact_score`.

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
| `cpe_dictionary_schema.json` | Every record in `cpe_dictionary_store.json` (validated by `CPEDictionaryStore.upsert` before write) |

`jsonschema` is a declared project dependency (installed via `uv sync`). Validation is skipped silently if it is somehow unavailable.

---

## Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `NVD_API_URL` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | NVD CVE API endpoint |
| `NVD_CPE_API_URL` | `https://services.nvd.nist.gov/rest/json/cpes/2.0` | NVD CPE dictionary API endpoint (titles/deprecation harvest) |
| `NVD_API_KEY` | _(empty)_ | API key — the same key works for both the CVE and CPE endpoints; unauthenticated requests are rate-limited more aggressively |
| `NVD_MAX_ATTEMPTS` | `8` | Per-request retry budget for transient 503/5xx/429 and network errors |
| `NVD_TIMEOUT` | `90` | Per-request read timeout (seconds) |
| `NVD_BACKOFF_CAP` | `60` | Ceiling (seconds) on the exponential retry backoff so a long chain never runs away |
| `PIPELINE_CHUNK_DAYS` | `30` | Max width of each date chunk the fetch window is split into (≤120, NVD's cap); `last_run` advances per completed chunk |
| `PIPELINE_PAGE_BATCH` | `5` | Pages ingested+persisted per durable cursor advance within a feed |
| `PIPELINE_HARVEST_TITLES` | `0` | Legacy-path only: when `1`, runs the CPE-title harvest inline per batch during a `run_pipeline` run. Off by default — CPE titles are populated out-of-band by the silver-driven CPE dictionary jobs (`bulk_dictionary` / `refresh_dictionary`), so the harvest never gates the ingest critical path |
| `NVD_HARVEST_WORKERS` | `6` | Thread-pool width for the CPE-title harvest; overlaps network latency without exceeding the shared rate limit |
| `NVD_HARVEST_FAILURE_WINDOW` | `25` | Sliding window (recent completions) for the harvest circuit breaker |
| `NVD_HARVEST_FAILURE_RATIO` | `0.8` | Failure rate over that window at which the harvest aborts (NVD down, not flaky) |
| `SERVE_RETAIN` | `5` | Snapshots the publish step retains; older ones are pruned (never the one `current` points at) |
| `SEARCH_CONCURRENCY` | half the host's cores | Concurrent `/search` rankings allowed (issue 181). Search costs ~0.5–1.5 s of CPU regardless of `?limit=`, so it is bounded on concurrent work rather than on rows; sized off cores because per-query timings vary ~2× run to run |
| `SEARCH_ADMISSION_WAIT` | `1.0` | Seconds a search waits for a slot before being shed with a `503` + `Retry-After`. Non-zero so a brief overlap — ordinary traffic — is served rather than refused |

Set these in a `.env` file at the project root (loaded automatically via `python-dotenv`).

---

## Running Tests

```
python -m pytest
```

Tests do not touch the real `data/processed/` directory or `data/warehouse.duckdb`. Store tests use `InMemoryBackend`; filesystem tests use `tmp_path` fixtures. Warehouse loader tests (`tests/test_load_warehouse.py`) build the **core star** (the retired JSON build produces no marts) in an in-memory DuckDB (`:memory:`) from tiny JSON fixtures and assert the suffix naming, grains, referential integrity, dimension dedup, the Primary/newest headline rule (and NULL when no Primary), `cvss_dim`/`cve_cvss_bridge` shape, count measures, gap-free dates, and load idempotency. The **gold marts** (and the KEV/EPSS/CWE enrichment) are asserted in `tests/test_load_warehouse_silver.py`, which builds the silver-reading star + marts from seeded silver Parquet and checks each mart's grain and measures (`*_mart` suffix naming). `tests/test_cvss_extractor.py` covers the multi-version extractor and the pure headline selector; `tests/test_cvss_store.py` covers multi-CVSS store/replace.
