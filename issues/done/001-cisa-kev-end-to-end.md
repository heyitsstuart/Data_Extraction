## Parent PRD

`issues/prd.md` — *KEV + EPSS + CWE Enrichment and Three Frontend-Driving Marts*

## What to build

The CISA KEV source, end-to-end, from external feed to queryable gold. This is the
**pattern-setting slice**: it establishes the shared shape (config env var, single-bulk
download client reusing `_request_with_retry`, typed atomic silver reference writer,
standalone idempotent ledger-recorded refresh job) that EPSS (002) and CWE (003) follow.

End-to-end behaviour:

- A KEV client fetches and parses the CISA `known_exploited_vulnerabilities.json` bulk
  feed into per-CVE records (signals + descriptive text — see PRD *Implementation
  Decisions → External source clients*).
- A silver writer persists them as a flat typed Parquet at `data/silver/kev/data.parquet`,
  always writing a typed file even when empty (mirrors the CPE dictionary writer).
- A `refresh_kev` job (runnable via `python -m ...`) fetches → writes → records one
  `kev_refresh` row to the runs ledger; full-snapshot replace, idempotent.
- The silver-reading gold build folds the KEV **signals** onto `cve_fact`
  (`is_kev`, `kev_date_added`, `kev_due_date`, `known_ransomware_use`) via LEFT JOIN, and
  builds a new `kev_dim` (keyed by `cve_id`) holding the **descriptive text**
  (vulnerability name, short description, required action). CVEs absent from KEV get
  FALSE/NULL and are not dropped.

See PRD *Implementation Decisions → Gold star changes* for the exact column/dim shape.

## Acceptance criteria

- [ ] KEV client fetches + parses the CISA JSON into normalized per-CVE records; feed URL is overridable via an env var (consistent with `NVD_API_URL` / `NVD_CPE_API_URL`); no API key required.
- [ ] Silver KEV writer produces a typed `data/silver/kev/data.parquet` atomically, and writes a typed zero-row file for an empty feed.
- [ ] `refresh_kev` job runs end-to-end, is idempotent (re-running yields the same dataset), and records a `kev_refresh` row to the runs ledger.
- [ ] `cve_fact` gains `is_kev`, `kev_date_added`, `kev_due_date`, `known_ransomware_use`; `kev_dim` (cve_id + descriptive text) is added and registered in `STAR_TABLES`.
- [ ] CVEs not in KEV fold to `is_kev=FALSE` / NULL signals and remain in `cve_fact` (no rows dropped); the whole warehouse still rebuilds in one transaction.
- [ ] Tests: KEV client with mocked HTTP (parse, empty/malformed, retry); silver writer (round-trip schema/types, empty catalog, atomicity); `refresh_kev` orchestrator with injected fake (idempotency, ledger row); gold fold-in + `kev_dim` in DuckDB `:memory:`.
- [ ] `data/data_validation.sql` updated: DESCRIBE + COUNT + sample blocks for `kev_dim`, and the new `cve_fact` KEV columns reflected in its `cve_fact` section.

## Operational note

The silver **CPE dictionary harvest may be running in the background**. It writes only to
`data/silver/cpe_dictionary/`; this slice writes only to `data/silver/kev/`, so they do
not conflict (atomic writes keep each dataset independent). Do **not** pause or kill the
harvest to work this slice.

## Blocked by

None — can start immediately.

## User stories addressed

- User story 1, 2, 7, 17 (KEV signals + descriptive text)
- User story 18 (coverage gaps stay visible)
- User story 19, 20, 21, 22 (standalone refresh job, ledger-recorded, idempotent, silver Parquet)
- User story 24 (atomic rebuild)
