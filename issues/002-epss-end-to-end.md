## Parent PRD

`issues/prd.md` — *KEV + EPSS + CWE Enrichment and Three Frontend-Driving Marts*

## What to build

The EPSS source, end-to-end, reusing the client/writer/refresh/config pattern established
in 001. EPSS is the FIRST.org daily exploit-probability feed.

End-to-end behaviour:

- An EPSS client downloads and decompresses the daily gzipped CSV, skips the
  model-version/score-date comment header, and yields `{cve_id, epss_score,
  epss_percentile, score_date}` records (see PRD *Implementation Decisions → External
  source clients*).
- A silver writer persists them to a flat typed `data/silver/epss/data.parquet`,
  **filtered to CVE ids already present in silver** (referenced-only), **latest snapshot
  only** (no dated history), typed-even-if-empty, atomic.
- A `refresh_epss` job fetches → filters → writes → records one `epss_refresh` row to the
  runs ledger; full-snapshot replace, idempotent.
- The gold build folds `epss_score`, `epss_percentile`, `epss_score_date` onto `cve_fact`
  via LEFT JOIN; CVEs without an EPSS row get NULL and are not dropped.

## Acceptance criteria

- [ ] EPSS client downloads + gunzips + parses the daily CSV (header skipped) into normalized records; feed URL overridable via env var; no API key.
- [ ] Silver EPSS writer produces a typed `data/silver/epss/data.parquet` atomically, keeps only the latest snapshot, and **filters to cve_ids present in the silver `cve` dataset**; empty input still writes a typed zero-row file.
- [ ] `refresh_epss` job runs end-to-end, is idempotent, and records an `epss_refresh` ledger row.
- [ ] `cve_fact` gains `epss_score`, `epss_percentile`, `epss_score_date`; CVEs absent from EPSS fold to NULL and remain in `cve_fact`.
- [ ] Tests: EPSS client with mocked HTTP (gzip decode + header skip, empty/malformed, retry); silver writer (round-trip, filter-to-known-CVEs against a seeded silver `cve` dataset, empty case); `refresh_epss` orchestrator (idempotency, ledger row); gold fold-in in DuckDB `:memory:`.
- [ ] `data/data_validation.sql` updated to reflect the new `cve_fact` EPSS columns.

## Operational note

The CPE dictionary harvest may be running in the background (writes only to
`data/silver/cpe_dictionary/`). This slice writes only to `data/silver/epss/` and reads
the silver `cve` dataset for filtering — no conflict. Do not pause the harvest.

## Blocked by

- Blocked by `issues/001-cisa-kev-end-to-end.md` (reuses the shared client/writer/refresh-job/config pattern it establishes).

## User stories addressed

- User story 4, 5 (EPSS score + percentile)
- User story 18 (coverage gaps stay visible)
- User story 19, 20, 21, 22 (standalone refresh job, ledger-recorded, idempotent, silver Parquet)
- User story 23 (filtered to known CVEs)
