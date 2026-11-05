# CVE Intelligence Warehouse: NVD → Medallion Pipeline → Star Schema → Analyst Console

An end-to-end data engineering project that incrementally ingests the **entire NIST National
Vulnerability Database** (385,893 CVEs, 1988 → 2026) through a **bronze → silver → gold
medallion architecture**, models it as a **DuckDB star schema with 12 analytical marts**,
enriches it with real exploitation signals (**CISA KEV**, **FIRST EPSS**, **MITRE CWE**), and
publishes immutable snapshots behind a **read-only FastAPI service and a five-tab analyst
console**.

> **Version 0.5.0**: feature-complete pipeline, warehouse and console, running locally.
> `v1.0.0` will mark the first public deployment. See [Roadmap](#roadmap).

![Pipeline architecture: NVD API → bronze → silver → gold → publish, with KEV/EPSS/CWE/CPE enrichment feeds](docs/pipeline_flow.png)

---

## Executive Summary (for hiring managers)

- ✅ **Pipeline scope:** incremental, resumable ingestion of a rate-limited public API (NVD v2) plus four reference feeds, landing **~450 MB of raw history** and rebuilding a **2.6M-row bridge** warehouse with zero manual steps: `python -m src.pipeline`.
- ✅ **Data modeling:** a single-fact **star schema** (`cve_fact`, 5 dimensions, 4 many-to-many bridges, a role-playing date dimension) and **12 marts**, each with a documented grain, built SQL-first in one transaction.
- ✅ **Production practices:** immutable bronze replay log, idempotent replace-if-newer silver upserts, crash-safe gold rebuilds, per-stage run locks, an append-only runs ledger, schema validation at the boundary, and **850+ automated tests** (Python + JavaScript).
- ✅ **Serving:** versioned, atomically published snapshots (Parquet + DuckDB) behind a read-only API with admission control, full-text search, and a dependency-free console used to triage real vulnerabilities.

---

## Problem & Context

Vulnerability-management and AppSec teams ask the same questions every day:

- *Which **known-exploited** vulnerabilities should we fix first, and which have no patch?*
- *Is the **version** of product X that we run affected, and by what?*
- *Which **weakness classes** (CWEs) are growing, and how are vulnerabilities typically reached?*
- *How much of the catalog has NVD actually **scored**, and who scored the rest?*

**Challenge.** The answers are spread across four publishers in four formats. NVD's API is
paginated, rate-limited (5–50 requests / 30 s), capped at 120-day query windows, and revises
records after publication. CVSS exists in up to four versions from multiple scorers per CVE.
Affected products are CPE strings with version *ranges*, not flat lists. And since April 2026
NVD no longer enriches most new CVEs, so missing data has to be shown as missing rather than
read as "safe".

**Solution.** A medallion pipeline that keeps an immutable copy of everything it fetched,
derives a clean typed tier from it offline, and rebuilds a dimensional warehouse whose marts
answer each question directly. A published snapshot then serves the warehouse to a console
built around those questions.

---

## Tech Stack

| Layer | Tools |
|---|---|
| Language & packaging | **Python 3.14**, [**uv**](https://docs.astral.sh/uv/) (locked dependencies) |
| Storage & compute | **DuckDB** (warehouse, Parquet I/O, BM25 full-text search), **Parquet** (silver tier), gzip **NDJSON** (bronze tier) |
| Modeling | **SQL-first** star schema + marts (`CREATE OR REPLACE … AS SELECT`, one transaction) |
| Ingestion | `requests` with retry/backoff, `jsonschema` validation |
| Serving | **FastAPI** + **uvicorn** read API; no-build vanilla-JS console with vendored **ECharts** and **DuckDB-WASM** |
| Quality | **pytest** (Python), **node --test** (JavaScript) |
| Workflow | Git / GitHub (96 merged PRs, issue-driven specs) |

---

## Repository Structure

```
src/
├── extract/          # API clients: NVD CVE + CPE dictionary, CISA KEV, FIRST EPSS, MITRE CWE; retry/backoff
├── transform/        # Pure transforms: CPE / CVSS / reference extraction, normalisation, merge
├── bronze/           # Immutable raw landing (feed=/date=/*.ndjson.gz) + resumable window sweep
├── silver/           # Bronze → typed Parquet (cve, cpe_match, cvss, cwe, reference); KEV / EPSS / CWE / CPE-dictionary jobs
├── load/
│   ├── schema_silver.sql  # Gold star schema: facts, dimensions, bridges (reads silver Parquet)
│   ├── marts.sql          # The 12 marts, one per analytical question
│   └── run_load.py        # Renders + executes both in a single transaction
├── pipeline/         # `python -m src.pipeline`: one incremental bronze → silver → gold → publish cycle
├── publish/          # Versioned, immutable serving snapshots + atomic `current` pointer
├── serve/            # FastAPI read API, admission control, and the analyst console (dashboards/console/)
├── ledger/           # Append-only runs ledger + per-stage run locks
├── migrate/          # Validation + strangler-fig cutover harness (legacy JSON stores → medallion)
├── store/            # Legacy JSON-store path (retired; kept for lineage and tests)
└── config/           # Paths and endpoints
tests/                # pytest suite; tests/js/ holds the console's node unit tests
docs/                 # Architecture, operations runbook, lineage, setup, diagrams, screenshots
data/                 # bronze/ silver/ warehouse.duckdb serve/ … (all generated, git-ignored)
*_schema.json         # JSON Schemas enforced on every record before it is written
```

---

## Pipeline Architecture

### 🥉 Bronze: immutable raw replay log
- **Code:** [`src/bronze/`](src/bronze/), [`src/extract/cve_api.py`](src/extract/cve_api.py)
- **Purpose:** land every NVD response verbatim, append-only, as `feed=/date=/*.ndjson.gz`. Each cycle sweeps only the `[last_run, now]` window, split into NVD's 120-day limit.
- **Why:** anything downstream can be rebuilt with **zero API calls**, and a bad transform never costs a re-download.

### 🥈 Silver: typed, deduplicated Parquet
- **Code:** [`src/silver/`](src/silver/)
- **Purpose:** derive month-partitioned Parquet datasets (CVE, CPE match, CVSS, CWE, references) with **replace-if-newer** upserts keyed on `cve_id`, so re-running any window is idempotent.
- **Enrichment:** separate daily jobs fold **CISA KEV**, **FIRST EPSS**, **MITRE CWE** and a locally mirrored **NVD CPE dictionary** (bulk download once, then incremental refresh) into silver.

### 🥇 Gold: star schema
- **Code:** [`src/load/schema_silver.sql`](src/load/schema_silver.sql)
- **Purpose:** a full, idempotent rebuild from silver in **one transaction**, so a failed load rolls back to the last good warehouse.
- **Grain:** `cve_fact` has **exactly one row per CVE**, including CVEs with no product, score or weakness data, so coverage questions can be answered.

![Warehouse star schema: cve_fact surrounded by dimensions and many-to-many bridges](docs/warehouse_erd.png)

| Table | Type | Grain | Rows |
|---|---|---|---:|
| `cve_fact` | Fact | one per CVE | 385,893 |
| `date_dim` | Dimension (role-played ×3: published / modified / first-ingested) | one per calendar day, gap-free | 13,888 |
| `cpe_dim` | Dimension | one per distinct product identity (md5 of 8 CPE fields) | 370,217 |
| `cvss_dim` | Dimension | one per distinct CVSS version + vector | 7,790 |
| `cwe_dim` | Dimension | one per CWE id, with MITRE name | 809 |
| `kev_dim` | Dimension | one per known-exploited CVE | 1,739 |
| `cve_cpe_bridge` | Bridge | CVE × product × affected-version window | 2,590,169 |
| `cve_reference_bridge` | Bridge | CVE × reference URL (tags as a `LIST`) | 2,219,743 |
| `cve_cvss_bridge` | Bridge | CVE × CVSS version × scorer (Primary / Secondary) | 633,726 |
| `cve_cwe_bridge` | Bridge | CVE × CWE (Primary / Secondary) | 397,336 |

**Key modeling decisions** (full rationale in [`docs/architecture.md`](docs/architecture.md#dimensional-modeling-decisions)):
- **Headline CVSS rule:** NVD's Primary score, newest version first (v4.0 → v3.1 → v3.0 → v2.0). The same rule is implemented in Python (ingest) and in SQL (warehouse). CNA/vendor scores sit *beside* it (`secondary_*`, `effective_*`), and `score_provenance` (`NVD` / `SECONDARY_ONLY` / `NONE`) says which case applies, so aggregate trends never change meaning.
- **Version windows live on the bridge, not the dimension.** One product affected by many CVEs has a different version range in each, so storing the ranges on `cpe_dim` would explode it.
- **Missing data is `NULL`, never a sentinel.** `COUNT(base_score)` vs `COUNT(*)` gives scoring coverage directly.

### 📊 Marts: one per analytical question
- **Code:** [`src/load/marts.sql`](src/load/marts.sql), rebuilt in the same transaction as the star.

| Mart | Grain | Answers |
|---|---|---|
| `severity_trends_mart` | year × month × headline severity | How is volume and severity moving? |
| `cvss_methodology_mart` | CVSS version × scorer type | How do scoring versions and scorers compare? |
| `exploitability_mart` | attack vector × analysed × exploit-ref × patch-ref | How big is the "remote, exploit public, no patch" cohort? |
| `vendor_risk_mart` | vendor × product | Which products carry the most and most severe CVEs? |
| `weakness_mart` | CWE × publication year | Which weakness classes dominate, with KEV share and average EPSS? |
| `remediation_mart` | year × month × severity × patch × advisory | How is the patch backlog trending? |
| `kev_deadline_mart` | one per KEV CVE | What should be remediated first? (ransomware → EPSS band → CVSS) |
| `product_lookup_mart` | vendor × product × CVE × version window | Is my version affected? |
| `product_index_mart` | vendor × product | Product autocomplete, ranked by CVE count |
| `cve_catalog_mart` | one per CVE | Search, list and detail without request-time joins |
| `recent_activity_mart` | one per CVE published/modified in the last 30 days | What's new and dangerous? |
| `headline_stats_mart` | single row | Landing-page KPIs and data freshness |

### 🚀 Publish & serve
- **Code:** [`src/publish/`](src/publish/), [`src/serve/`](src/serve/)
- **Purpose:** each cycle publishes an **immutable, versioned snapshot** (marts as Parquet and CSV downloads, plus a read-only DuckDB file with a BM25 search index) and swaps an atomic `current` pointer. The API hot-swaps to new snapshots. If a publish fails, the previous snapshot keeps serving.
- **API:** `/cves`, `/cves/{id}`, `/search`, `/products/suggest`, `/products/lookup`, `/kev/deadlines`, `/activity/recent`, `/aggregates/*`, `/stats/headline`, `/downloads`, `/health`. All read-only. Full-text search runs under admission control, so a burst of searches is rejected rather than queued behind every other endpoint.

---

## The Analyst Console

A no-build, dark-first console served from the same origin as the API. Every view states
what the data **cannot** tell you, and coverage gaps are labelled rather than hidden.

| | |
|---|---|
| ![Console overview: catalog KPIs, severity trend and newly published CVEs](docs/images/console_overview.png) | ![KEV worklist ranked by ransomware use, EPSS band and CVSS](docs/images/console_kev.png) |
| **Console:** catalog KPIs, NVD scoring coverage, severity trend, newly published and actively dangerous CVEs | **KEV worklist:** 1,739 known-exploited CVEs ranked ransomware-first, then by EPSS band, then by CVSS |
| ![Product lookup: Apache Log4j 2.14.1 is affected by 10 CVEs, Log4Shell detail open](docs/images/console_products.png) | ![Analytics: whole-history severity trend and top-25 CWE ranking](docs/images/console_analytics.png) |
| **Products:** "is my version affected?" Log4j 2.14.1 returns 10 CVEs, with Log4Shell's KEV and EPSS context | **Analytics:** severity trend since 1988, top-25 CWEs by year, product ranking, patch availability, attack vectors |

---

## Data Engineering Skills Demonstrated

**ETL / ELT pipeline development**
- Incremental extraction against a rate-limited, paginated API with windowing, retry/backoff and a resumable high-water mark that advances only after gold succeeds
- Medallion layering with an immutable replay log, so every downstream tier can be rebuilt offline
- Bulk Parquet writes through DuckDB (replacing row-by-row `executemany`, which had been the slowest stage)
- A **strangler-fig migration** from a legacy JSON-store pipeline, gated by key-parity validation ([`docs/lineage.md`](docs/lineage.md))

**Dimensional modeling**
- Single-fact star with a role-playing date dimension, many-to-many bridges, content-hashed surrogate keys, and natural keys where they are clean
- Documented grain for every table and mart; marts as thin, disposable projections over the star

**Advanced SQL (DuckDB)**
- Window functions for deterministic "newest wins" selection, `LIST` columns, `read_parquet` globbing, `bool_or`, conditional aggregates, BM25 full-text search
- Version-range evaluation (`start/end × including/excluding`) for affected-product lookup

**Data quality & production practices**
- JSON Schema validation at the boundary, NULL-not-sentinel storage, explicit coverage measures (`score_provenance`, unscored buckets)
- Single-transaction rebuilds, per-stage file locks, an append-only **runs ledger** of every stage, and documented exit codes and recovery runbooks ([`docs/operations.md`](docs/operations.md))
- 677 pytest tests + 194 JavaScript unit tests, all passing at v0.5.0

---

## Known Limitations

- **NVD's enrichment retreat (April 2026).** NVD now adds CPEs, CVSS and reference tags only for prioritised CVEs. In this warehouse, 2026 CVEs are **47% CPE-mapped** and **18.5% NVD-scored** (vs. 100% / 92% in 2023). The console labels this coverage gap, and v2 adds sources beyond NVD.
- **Duplicate CVE versions in silver.** Silver can keep two versions of the same CVE when both arrive in one batch. The fix and an in-place repair are already specified.

## Roadmap

| Version | Scope |
|---|---|
| **v0.5.0** *(this)* | Feature-complete pipeline, warehouse, marts, API and console, running locally |
| **v1.0.0** | First public deployment: snapshots published to Cloudflare R2 (Parquet-only), edge caching with purge-on-publish, server-side bounds on product lookup, one-box hosting |
| **v2** | A correct pipeline that is honest about coverage after NVD's retreat: silver keeps exactly one version per CVE, affected-product and score data from beyond NVD (CVE List V5 CNA data, CISA Vulnrichment, OSV), plus maintainability work |

Tracked as GitHub issues: [v2 map #187](https://github.com/heyitsstuart/Data_Extraction/issues/187) and [go-live #179](https://github.com/heyitsstuart/Data_Extraction/issues/179).

---

## Quick Start

Requires **Python 3.14+** and **uv**. The full guide is [`docs/setup.md`](docs/setup.md).

```bash
uv sync --group dev                          # install locked dependencies
echo "NVD_API_KEY=your-key" > .env           # free key: nvd.nist.gov/developers
python -m src.pipeline                       # one incremental cycle: bronze → silver → gold → publish
python -m src.serve                          # API + console at http://127.0.0.1:8000/dashboards/console/
```

The first run bootstraps all of NVD and takes a while, even with an API key. After that, each cycle fetches only what changed.

```bash
python -m pytest                             # Python suite
node --test tests/js/*.test.mjs              # console unit tests
```

## Documentation

| Doc | Covers |
|---|---|
| [`docs/setup.md`](docs/setup.md) | First-time setup: prerequisites, install, `.env`, first run, tests |
| [`docs/architecture.md`](docs/architecture.md) | Every major design decision and **why** it was made |
| [`docs/operations.md`](docs/operations.md) | Command surface, exit codes, failure modes and recovery |
| [`docs/lineage.md`](docs/lineage.md) | Data lineage and the legacy → medallion cutover |
| [`CONTEXT.md`](CONTEXT.md) | Deep reference: module map, output schemas, environment variables, example queries |
| [`data/data_validation.sql`](data/data_validation.sql) | Ad-hoc warehouse inspection script for the DuckDB CLI |

Diagrams are generated by [`docs/generate_diagrams.py`](docs/generate_diagrams.py).
