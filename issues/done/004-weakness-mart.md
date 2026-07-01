## Parent PRD

`issues/prd.md` — *KEV + EPSS + CWE Enrichment and Three Frontend-Driving Marts*

## What to build

`weakness_mart` — the weakness-class (CWE) mart that serves AppSec engineers and
threat-intelligence analysts. A thin projection off the enriched star.

Grain **per `(cwe_id, year)`** (publication year), joining `cve_cwe_bridge → cve_fact →
date_dim` and the enriched `cwe_dim`. Measures: cve_count, avg/max base_score, KEV share,
average EPSS, exploit-reference share, plus the readable `cwe_name`/`abstraction`. Rows
with NULL signals are kept, not dropped, so coverage gaps stay visible. See PRD
*Solution → Three new marts* and *Implementation Decisions → Marts*.

## Acceptance criteria

- [ ] `weakness_mart` built in `marts.sql` at grain `(cwe_id, year)` and registered in `MART_VIEWS`.
- [ ] Carries cve_count, avg/max base_score, KEV share, average EPSS, exploit-reference share, and the enriched `cwe_name`/`abstraction`.
- [ ] CWE ids without catalog names still appear (NULL name); CVEs without a Primary CVSS / KEV / EPSS still contribute to counts (NULL-signal rows kept).
- [ ] Built within the single warehouse-rebuild transaction.
- [ ] Tests: grain correctness and the KEV/EPSS/CWE-name measures asserted in DuckDB `:memory:` (mirrors existing mart tests).
- [ ] `data/data_validation.sql` updated: DESCRIBE + COUNT + sample blocks for `weakness_mart`.

## Operational note

The CPE dictionary harvest may be running in the background. Building/validating this mart
triggers a full gold rebuild from silver, which is safe alongside the harvest (gold reads
silver; the harvest's atomic writes to `data/silver/cpe_dictionary/` are independent). Do
not pause the harvest.

## Blocked by

- Blocked by `issues/001-cisa-kev-end-to-end.md` (KEV signals on `cve_fact`)
- Blocked by `issues/002-epss-end-to-end.md` (EPSS columns on `cve_fact`)
- Blocked by `issues/003-mitre-cwe-catalog-end-to-end.md` (enriched `cwe_dim` names)

## User stories addressed

- User story 8, 9, 10 (readable weakness mart, severity + KEV/EPSS exposure, per-year breakdown)
- User story 11, 12 (top weaknesses per year, known-exploited share per weakness)
