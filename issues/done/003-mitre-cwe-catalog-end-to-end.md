## Parent PRD

`issues/prd.md` — *KEV + EPSS + CWE Enrichment and Three Frontend-Driving Marts*

## What to build

The MITRE CWE catalog source, end-to-end, reusing the pattern from 001. This is the
static weakness dictionary that makes `cwe_dim` human-readable. **Note:** this slice
reverses the earlier "cwe_dim stays a bare cwe_id" decision (see PRD *Solution* and
*Implementation Decisions → Gold star changes*).

End-to-end behaviour:

- A CWE client downloads the MITRE CWE list CSV and yields `{cwe_id, name, abstraction,
  description}` records, **normalizing the id to the warehouse's `CWE-<n>` form** (MITRE's
  CSV uses bare numeric ids).
- A silver writer persists them to a flat typed `data/silver/cwe_catalog/data.parquet`,
  typed-even-if-empty, atomic.
- A `refresh_cwe` job fetches → writes → records one `cwe_refresh` row to the runs ledger;
  full-snapshot replace, idempotent.
- The gold build enriches `cwe_dim` by LEFT JOINing the catalog: `cwe_id`s present in
  `cve_cwe_bridge` but absent from the catalog (e.g. `NVD-CWE-noinfo`, `NVD-CWE-Other`)
  keep NULL `cwe_name`/`abstraction`/`description` and are not dropped.

## Acceptance criteria

- [ ] CWE client downloads + parses the MITRE CWE CSV into normalized records with ids in `CWE-<n>` form; feed URL overridable via env var; no API key.
- [ ] Silver CWE writer produces a typed `data/silver/cwe_catalog/data.parquet` atomically; empty input still writes a typed zero-row file.
- [ ] `refresh_cwe` job runs end-to-end, is idempotent, and records a `cwe_refresh` ledger row.
- [ ] `cwe_dim` gains `cwe_name`, `abstraction`, `description`; bridge cwe_ids absent from the catalog keep NULL attributes and remain in `cwe_dim`.
- [ ] Tests: CWE client with mocked HTTP (parse + id normalization, empty/malformed, retry); silver writer (round-trip, empty case); `refresh_cwe` orchestrator (idempotency, ledger row); enriched `cwe_dim` in DuckDB `:memory:` (matched + unmatched-id rows).
- [ ] `data/data_validation.sql` updated to reflect the enriched `cwe_dim` columns.

## Operational note

The CPE dictionary harvest may be running in the background (writes only to
`data/silver/cpe_dictionary/`). This slice writes only to `data/silver/cwe_catalog/` — no
conflict. Do not pause the harvest.

## Blocked by

- Blocked by `issues/001-cisa-kev-end-to-end.md` (reuses the shared client/writer/refresh-job/config pattern it establishes).

## User stories addressed

- User story 8 (human-readable CWE names — the enrichment that makes weakness_mart usable)
- User story 18 (coverage gaps stay visible)
- User story 19, 20, 21, 22 (standalone refresh job, ledger-recorded, idempotent, silver Parquet)
