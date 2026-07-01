# Data lineage & the medallion migration

This warehouse moved from a JSON-store pipeline to a **bronze → silver → gold** medallion
architecture under a strangler cutover (issue 008). This document records the lineage
roots, how each tier rebuilds, and the migration/cutover procedure.

## Lineage roots

> **Bronze begins at migration; pre-migration history roots at the bronze captured during
> the mass-mod sweep.**

- **Bronze** (`data/bronze/feed=<feed>/date=<YYYY-MM-DD>/*.ndjson.gz`) is the immutable
  replay log: raw NVD vulnerability envelopes landed verbatim, never transformed. Its
  history begins at the migration — specifically with the **mass-modification bootstrap
  sweep** (issue 004), which captured the near-complete catalog while NVD's modified feed
  re-emitted every CVE. There is no bronze older than that capture; reconstructing earlier
  raw history is explicitly out of scope (it is documented here, not back-filled).
- **Silver** (`data/silver/<table>/month=<YYYY-MM>/data.parquet`) is typed, deduplicated,
  month-partitioned Parquet. It is **rebuildable from bronze with zero API calls.** CVEs
  the mass-mod sweep did not re-emit are folded in from the **legacy JSON stores** (issue
  006), which themselves descend from the prior month of pipeline runs. Legacy-sourced CPE
  rows carry `criteria = NULL` (only bronze captures the raw criteria string); the rest is
  identical.
- **Gold** (`data/warehouse.duckdb`) is the DuckDB star + marts, **rebuildable from silver
  with zero API calls** (`python -m src.load`, or `--scratch` for a non-authoritative copy).
  The dimensional model, md5
  surrogate keys, headline-CVSS rule, and single-transaction idempotent rebuild are
  unchanged across the migration.

The CPE dictionary catalog (`data/silver/cpe_dictionary/data.parquet`) holds product
titles / deprecation. It is harvested separately off silver `criteria` (issue 009); until
harvested it is an empty (but present) Parquet, so the gold `cpe_dim` enrichment join
LEFT JOINs to `NULL` rather than failing.

## Enrichment reference datasets (KEV / EPSS / CWE catalog)

Three external reference sources enrich the star with real exploitation signals and
human-readable weakness names. Each is a **flat, typed Parquet** under `data/silver/`
(keyed by CVE or CWE, **not** month-partitioned, like `cpe_dictionary`), populated by its
own standalone, idempotent, ledger-recorded refresh job that runs **outside the
steady-state critical path** (see `docs/operations.md`). Like the CPE dictionary, each is
written typed-even-if-empty, so the gold build `read_parquet`s it unconditionally and a
CVE/CWE with no entry simply LEFT JOINs to `NULL`/`FALSE` (never dropped).

| Source | External feed | Silver dataset | Refresh job | Gold fold-in |
| --- | --- | --- | --- | --- |
| **CISA KEV** | `known_exploited_vulnerabilities.json` (bulk JSON, ~1.3k entries) | `data/silver/kev/data.parquet` | `python -m src.silver.refresh_kev` | `cve_fact.is_kev` / `kev_date_added` / `kev_due_date` / `known_ransomware_use` (LEFT JOIN) + `kev_dim` (descriptive text) |
| **EPSS** | FIRST.org daily `epss_scores-YYYY-MM-DD.csv.gz` (gzipped CSV) | `data/silver/epss/data.parquet` | `python -m src.silver.refresh_epss` | `cve_fact.epss_score` / `epss_percentile` / `epss_score_date` (LEFT JOIN) |
| **MITRE CWE catalog** | MITRE CWE list CSV (~960 entries) | `data/silver/cwe_catalog/data.parquet` | `python -m src.silver.refresh_cwe` | enriches `cwe_dim` with `cwe_name` / `abstraction` / `description` (LEFT JOIN) |

Each feed URL is overridable via an environment variable (`CISA_KEV_URL`, `EPSS_FEED_URL`,
`CWE_CATALOG_URL`), consistent with `NVD_API_URL` / `NVD_CPE_API_URL`. KEV and EPSS are
public and need no API key. Refresh jobs are **full-snapshot replace**: each run rewrites
the whole reference Parquet from the freshly fetched feed, so re-running is always safe.
EPSS keeps the **latest snapshot only** and is **filtered to CVE ids already in silver** at
write time (referenced-only, kept lean); CVEs ingested later pick up EPSS on the next
refresh.

These three sources feed the **gold marts**: `weakness_mart` (enriched `cwe_dim` +
KEV/EPSS off `cve_fact`), `remediation_mart` (KEV `due_date` overdue cohort), and
`cve_catalog_mart` (KEV/EPSS signals + KEV text + primary CWE name). Because the marts read
this silver-fed enrichment, they build only on the silver-reading gold path — the retired
legacy JSON build produces the core star only, no marts.

## Rebuilding offline (the lineage demo)

Every tier below bronze regenerates from local files with **no network**:

```bash
# silver <- bronze (transform-free landing replayed through the pure transforms)
python -m src.silver.from_bronze

# silver <- legacy JSON stores (fills any CVE the mass-mod sweep missed)
python -m src.silver

# gold <- silver (into the scratch warehouse)
python -m src.load --scratch

# ...or do the whole offline rebuild in one shot (wipes silver, rebuilds from bronze,
# optionally folds in the legacy union, rebuilds scratch gold):
python -m src.migrate lineage --with-legacy-union
```

`python -m src.migrate lineage` wipes silver first so the rebuild is demonstrably *from
bronze*, not an incremental top-up, and asserts the warehouse regenerates end to end.

## Migration validation & strangler cutover

The live warehouse stays authoritative until validation passes. The harness builds the new
tier **alongside** it (into `data/warehouse_scratch.duckdb`) and gates the cutover on two
independent checks:

1. **Count parity vs the pipeline checkpoint** — the migrated star's record counts must
   reproduce the checkpoint's totals: `cve_fact` ↔ `totalCVEs`, `cve_cpe_bridge` ↔
   `totalCPEs`, `cve_cvss_bridge` ↔ `totalCVSS`. A mismatch (beyond an operator-accepted
   `--tolerance`) blocks cutover.
2. **md5 key parity vs the legacy warehouse** — the live warehouse is attached read-only
   and every product / CVSS profile present in both stars must carry the same surrogate
   key, proving the silver build hashes identically to the JSON build.

```bash
# Build scratch gold and validate (never touches the live warehouse). Exit 0 = PASS.
python -m src.migrate validate

# Validate, then cut over ONLY on a clean pass and explicit confirmation (HITL):
python -m src.migrate promote --confirm
```

### When bronze is fresher than the checkpoint (superset mode)

The checkpoint is a point-in-time snapshot. If bronze was swept *after* the checkpoint was
written, the migrated tier legitimately carries **more** than the checkpoint — newer CVEs
and re-stamped configurations — so the exact-count gate fail-closes even though nothing was
lost. After human review, accept the fresher capture with `--allow-superset`, which swaps
the exact-count check for a non-lossy-superset check: every count must be **≥** the
checkpoint, **every live CVE must still be present** in the migrated tier (no data loss),
and md5 key parity must still hold.

```bash
python -m src.migrate validate --allow-superset
python -m src.migrate promote --confirm --allow-superset
```

> Migration of 2026-06-25 used superset mode: the checkpoint froze at 2026-06-21 but bronze
> was swept through 2026-06-23, so the migrated star carried +113 newer CVEs and +40,705 CPE
> / +15,902 CVSS rows from re-stamped configurations, with 0 CVEs lost and 0 md5 mismatches.

On a confirmed cutover the harness:

- **archives the legacy JSON stores** — moved into `data/archive/processed-<timestamp>/`,
  **retained, not deleted**, so they remain available through the grace period before
  eventual retirement; and
- **atomically promotes** the validated scratch warehouse into `data/warehouse.duckdb`.

After cutover, silver is the source of truth and gold is rebuilt from it
(`python -m src.load`).
