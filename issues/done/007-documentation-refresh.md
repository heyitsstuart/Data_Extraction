## Parent PRD

`issues/prd.md` — *KEV + EPSS + CWE Enrichment and Three Frontend-Driving Marts*

## What to build

A single coherent documentation pass after 001–006 are merged, bringing all project docs
in line with the enriched warehouse and the three new marts. (Per-feature
`data/data_validation.sql` updates were already handled inside each feature slice; this
slice is the prose/diagram docs only, plus a final consistency check of
`data_validation.sql`.)

Docs to update (see PRD *Further Notes → Documentation to update*):

- **Warehouse ERD** (`docs/warehouse_erd.dbml`) — new `kev_dim`, enriched `cwe_dim`
  (name/abstraction/description), new `cve_fact` KEV/EPSS columns, and the three new marts.
- **Lineage** (`docs/lineage.md`) — the three new external-source → silver → gold paths.
- **Operations** (`docs/operations.md`) — the three new refresh jobs (`refresh_kev`,
  `refresh_epss`, `refresh_cwe`), their schedule, and that they run **outside** the
  steady-state critical path alongside the existing CPE dictionary harvest.
- **CONTEXT.md** and **README.md** — reflect the new sources, columns, dims, and marts.

## Acceptance criteria

- [ ] ERD updated with `kev_dim`, enriched `cwe_dim`, new `cve_fact` columns, and `weakness_mart` / `cve_catalog_mart` / `remediation_mart`, including their relationships.
- [ ] `docs/lineage.md` documents the KEV, EPSS, and CWE-catalog source-to-gold paths.
- [ ] `docs/operations.md` documents the three refresh jobs, their cadence, and their relationship to the steady-state cycle and the concurrent CPE dictionary harvest.
- [ ] `CONTEXT.md` and `README.md` reflect the enrichment and the three marts.
- [ ] Final consistency check: `data/data_validation.sql` covers every new table/mart (`kev_dim`, the three marts) and the enriched columns — reconcile anything missed by the feature slices.
- [ ] No stale references to the reversed "cwe_dim stays bare" decision remain in the docs.

## Operational note

The CPE dictionary harvest may still be running when this slice is addressed. The
operations doc must describe it as an ongoing, separately-scheduled job (it does not block
or conflict with the new refresh jobs — each writes a distinct silver dataset). Do not
pause the harvest to complete this slice.

## Blocked by

- Blocked by `issues/001-cisa-kev-end-to-end.md`
- Blocked by `issues/002-epss-end-to-end.md`
- Blocked by `issues/003-mitre-cwe-catalog-end-to-end.md`
- Blocked by `issues/004-weakness-mart.md`
- Blocked by `issues/005-remediation-mart.md`
- Blocked by `issues/006-cve-catalog-mart.md`

## User stories addressed

- Supports all user stories by keeping the documentation, ERD, lineage, and operations
  guides accurate (cross-cutting; no single story).
