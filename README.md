# NVD CVE Data Pipeline & Warehouse

Incrementally ingests CVE (Common Vulnerabilities and Exposures) data from the **NVD API v2**,
lands it through a **medallion architecture** (bronze → silver → gold), and serves a
**DuckDB star-schema warehouse** for analytical / research SQL. Each run fetches only what was
published or modified since the last run, so the data set grows incrementally. The star is
enriched with real exploitation signals — **CISA KEV** (known-exploited) and **EPSS**
(exploitation probability) — and **MITRE CWE** names, driving frontend marts for weakness,
remediation-backlog, and per-CVE catalog views.

```
NVD API v2 ──▶ BRONZE ──▶ SILVER ──▶ GOLD ──▶ analysts / research SQL
            (raw NDJSON,  (typed,     (DuckDB star
             immutable)    dedup'd     + marts)
                           Parquet)
```

The application has been migrated from its original JSON-store pipeline to this medallion
architecture (a strangler-fig cutover); the legacy stores are archived. CPE titles come
from a locally mirrored NVD dictionary (bulk-downloaded once, kept fresh incrementally).
See [`docs/lineage.md`](docs/lineage.md) for that story.

## Quick start

Requires **Python 3.14+** and [**uv**](https://docs.astral.sh/uv/). Full instructions in
[`docs/setup.md`](docs/setup.md).

```bash
uv sync                                   # create venv + install locked deps
echo "NVD_API_KEY=your-key-here" > .env   # get a free key at nvd.nist.gov/developers
python -m src.pipeline                     # run one incremental medallion cycle (bronze→silver→gold→publish)
```

Then query the warehouse:

```bash
python -c "import duckdb; print(duckdb.connect('data/warehouse.duckdb').sql('SELECT count(*) FROM cve_fact'))"
```

## Documentation

| Doc | What it covers |
|-----|----------------|
| [`docs/setup.md`](docs/setup.md) | **Start here.** First-time environment setup: prerequisites, install, `.env`, first run, tests. |
| [`docs/architecture.md`](docs/architecture.md) | Architectural decisions and **why** they were made (the design rationale). |
| [`docs/operations.md`](docs/operations.md) | Operations runbook: command surface, exit codes, **failure modes & recovery**. |
| [`docs/lineage.md`](docs/lineage.md) | Data lineage and the medallion migration / strangler cutover procedure. |
| [`docs/architecture.md` → Diagrams](docs/architecture.md#diagrams) | Rendered [pipeline flow](docs/pipeline_flow.svg) and [warehouse star-schema ERD](docs/warehouse_erd.svg). |
| [`CONTEXT.md`](CONTEXT.md) | Deep reference: full module map, output schemas, env-var table, example queries. |
| [`issues/`](issues/) | The PRD and the per-issue history (001–009) that built the system. |

## Common commands

```bash
python -m src.pipeline                         # default: one incremental medallion cycle (resumable)
python -m src.load                             # rebuild gold from silver (no network)
python -m src.silver.bulk_dictionary           # one-time: mirror the NVD CPE dictionary + resolve titles
python -m src.silver.refresh_dictionary        # keep CPE titles fresh (modified-entries delta, cheap)
python -m src.silver.refresh_kev               # refresh CISA KEV known-exploited catalog (separate job)
python -m src.silver.refresh_epss              # refresh EPSS exploitation-probability scores (separate job)
python -m src.silver.refresh_cwe               # refresh MITRE CWE names (separate job)
python -m src.silver.from_bronze               # rebuild silver from bronze (no network)
python -m pytest                               # run the test suite
```

See [`docs/operations.md`](docs/operations.md) for the full command surface and recovery
recipes.

## Project layout

```
src/
  extract/     NVD API v2 clients (CVE + CPE dictionary) + KEV/EPSS/CWE feed clients, retry/backoff
  transform/   pure transforms: CPE/CVSS/reference extraction, normalization, merge
  bronze/      immutable raw NDJSON landing + resumable sweep
  silver/      bronze→silver transform/writer, dictionary harvest, KEV/EPSS/CWE refresh jobs, legacy union
  load/        gold: DuckDB star + marts (SQL-first), live/scratch/legacy builds
  store/       legacy JSON-store persistence (retired path)
  migrate/     migration validation + strangler cutover harness
  ledger/      append-only runs ledger (queryable run history)
  config/      paths + endpoints
data/          bronze/ silver/ warehouse.duckdb / runs_ledger.duckdb / archive/ (all git-ignored)
docs/          this documentation set
issues/        PRD + issue history
```
