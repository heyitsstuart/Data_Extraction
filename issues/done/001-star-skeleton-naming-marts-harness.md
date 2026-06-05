## Parent PRD

`issues/prd.md`

## What to build

The foundational spine of the new warehouse: a single-fact **star schema** in the
agreed `*_fact` / `*_dim` / `*_bridge` naming, plus the **two-layer build harness**
(core star + a marts layer), built entirely from the data **already present in the
JSON stores** — no new extraction. This slice is demoable on its own: running the load
produces the new-shape warehouse and the marts step runs (even if marts are added in
later slices).

See the PRD "Core star schema" and "Marts layer" sections. This slice creates:
`cve_fact` (headline CVSS folded from the current v3.1 store, `product_count`,
`cwe_count`), `date_dim` (gap-free, role-played by `published` and `last_modified`),
`cpe_dim`, `cwe_dim`, `cve_cpe_bridge`, `cve_cwe_bridge`, and `cve_reference_bridge`
(url only for now). The whole build runs in one transaction and is a full idempotent
rebuild, decoupled from extraction. Fields introduced in later slices
(multi-version CVSS, version ranges, ref tags/source, status/source, first_ingested,
CPE titles, cwe_type) are intentionally absent here.

## Acceptance criteria

- [ ] All core tables use the suffix naming convention (`cve_fact`, `cpe_dim`, etc.).
- [ ] `cve_fact` has exactly one row per CVE, including CVEs with no CPE and no CVSS.
- [ ] Headline CVSS (from the existing store) is folded into `cve_fact`; missing values are `NULL`, not sentinels.
- [ ] `date_dim` is gap-free across the full span and is role-played by `published` and `last_modified`.
- [ ] `cpe_dim` dedupes shared products to one row with multiple bridge rows.
- [ ] The build runs in a single transaction; a mid-build failure rolls back to the prior warehouse.
- [ ] The load is a full rebuild and is idempotent (re-running yields identical row counts).
- [ ] The load performs no API calls.
- [ ] A marts build step exists and runs as part of the load (harness in place even if marts land later).
- [ ] `run_load` reports row counts for the new table set.
- [ ] Warehouse tests mirror `tests/test_load_warehouse.py` in the new shape (grains, referential integrity, dedup, NULL handling, gap-free dates, idempotency).

## Blocked by

None - can start immediately.

## User stories addressed

Reference by number from the parent PRD:

- User story 1
- User story 9 (partial — published + last_modified roles)
- User story 10
- User story 17
- User story 21 (partial — product_count, cwe_count)
- User story 26
- User story 27
- User story 30
- User story 31
