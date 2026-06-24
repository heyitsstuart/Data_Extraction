## Parent PRD

`issues/prd.md`

## What to build

Point the existing DuckDB warehouse at silver, preserving its design.

Change the gold build to read silver Parquet instead of the JSON stores — a near 1:1
`read_json_auto` → `read_parquet` swap — while keeping the two-layer star + marts
structure, the single-transaction idempotent rebuild, the `*_fact`/`*_dim`/`*_bridge`/
`*_mart` naming, the deterministic md5 keys, the conformed gap-free date dimension,
bridge-carried relationship attributes, the headline CVSS rule, and the no-API-at-load
property. Build into a scratch warehouse so the live warehouse is untouched.

See PRD sections **Solution → Gold** and **Implementation Decisions → Module — gold
builder**.

## Acceptance criteria

- [ ] The star and marts build by reading silver Parquet; no JSON-store reads remain in the gold build.
- [ ] The star/marts shape (tables, columns, keys) is unchanged from the current warehouse.
- [ ] The build remains a single-transaction, idempotent rebuild that makes no API calls.
- [ ] md5 surrogate keys are computed identically to the current build (parity verifiable).
- [ ] The build targets a scratch warehouse, leaving the live warehouse authoritative.

## Blocked by

- Blocked by `issues/005-bronze-to-silver-transform-writer.md`

## User stories addressed

- User story 18
- User story 19

## What was built (AFK — code + tests)

The gold build now has a silver-reading path that produces the identical star + marts
into a scratch warehouse. All five acceptance criteria are verified by tests.

- `src/load/schema_silver.sql` — the near 1:1 `read_json_auto` -> `read_parquet` swap of
  `schema.sql`. Same star shape, same md5 keys, with two shape-preserving structural
  differences: (1) silver splits the per-CVE `references[]`/`cwe[]` arrays into their own
  flat datasets, so `cve_reference_bridge`/`cve_cwe_bridge` read those directly instead
  of `unnest()`-ing; (2) silver carries no `first_ingested`, so `first_ingested_date_key`
  is kept on `cve_fact` (shape parity) but NULL.
- `src/silver/cpe_dictionary.py` — `write_cpe_dictionary` materializes the CPE
  dictionary catalog into a single flat silver Parquet (`data/silver/cpe_dictionary/
  data.parquet`) so the gold build reads silver *only* (no JSON-store reads). Always
  writes a typed file, even empty, so the dict join LEFT JOINs to NULL when unharvested.
- `src/load/run_load.py` — `build_star_from_silver`, `load_warehouse_from_silver`
  (single transaction, idempotent, no API — same contract as `load_warehouse`), and
  `run_from_silver(silver_dir, db_path=DEFAULT_SCRATCH_DB_PATH)` which targets a SCRATCH
  warehouse. Marts are reused unchanged (they project off the star, not the source).
- `src/load/__main__.py` — `python -m src.load --silver` builds the scratch warehouse
  from silver; the default (no flag) still rebuilds the live warehouse from the JSON
  stores. `.gitignore`: ignore `data/warehouse_scratch.duckdb`.
- tests (`tests/test_load_warehouse_silver.py`, 11): materialize a real silver tier from
  the JSON warehouse's own fixtures (via the 006 legacy->silver transform + writer + dict
  writer) and build gold from it. **md5 key parity** (cpe_key/cvss_key sets identical to
  the JSON build — AC #4), **star row-count + cve_fact column parity** (AC #2), headline
  rule preserved, dict enrichment, **single-transaction idempotent rebuild** (AC #3),
  **no read_json in the executable schema** (AC #1), **scratch isolation** — live
  warehouse sentinel untouched (AC #5), empty-dictionary tolerance, and the first_ingested
  NULL gap. 214 passed (was 203).

Key decisions: a separate `schema_silver.sql` (rather than parametrizing `schema.sql`)
because the array-splitting and first_ingested differences make a single file awkward;
drift is guarded by the key/count/column parity tests against the JSON build. The CPE
dictionary is materialized into silver so "no JSON-store reads" is literally true (its
*harvest* off silver `criteria` is issue 009). first_ingested is dropped (NULL column) —
the documented gap from issue 006; it does not affect row counts or md5 keys, so
migration parity (008) holds.

Next: the real scratch build (`python -m src.load --silver`) runs once silver is
materialized (legacy union 006 run and/or the bronze->silver runner); issue 008's
validation harness builds silver->scratch gold and asserts the checkpoint totals +
md5 parity before the strangler cutover.
