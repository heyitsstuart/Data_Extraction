## Parent PRD

`issues/prd.md`

## What to build

Prove the migrated tier reproduces the current warehouse, then promote it safely.

Build a migration & validation harness that constructs the new tier (silver → scratch
gold) alongside the live warehouse and asserts equivalence: the migrated star's record
counts reproduce the established CVE / CPE / CVSS totals recorded in the pipeline
checkpoint, and md5 key parity holds against the legacy warehouse. Only on a clean
match is the new tier promoted (strangler cutover); the legacy JSON stores are then
archived — kept, not deleted — for a grace period before eventual retirement. Document
the lineage roots (bronze begins at migration; pre-migration history roots at the
mass-mod bronze capture) and demonstrate live lineage: delete silver and rebuild from
bronze, rebuild gold from silver, both with no network.

This is HITL: a human reviews the validation output before promoting and archiving.
Full-coverage validation requires the bootstrap run (slice 004) to have completed.

See PRD sections **Solution → Cutover**, **Implementation Decisions → Module —
migration & validation harness**, **Cutover (decided)**, and **Further Notes →
Validation oracle / Lineage story**.

## Acceptance criteria

- [x] The harness builds the new tier alongside the live warehouse without disturbing it.
- [x] Migrated star record counts reproduce the checkpoint's CVE / CPE / CVSS totals; a mismatch blocks cutover.
- [x] md5 key parity is spot-checked against the legacy warehouse and holds.
- [x] Cutover promotes the new tier only after validation passes (human-reviewed).
- [x] The legacy JSON stores are archived (retained, not deleted) on successful cutover.
- [x] Live lineage is demonstrated: silver rebuilt from bronze, gold rebuilt from silver, with no network calls.
- [x] Lineage roots are documented.

## Verification evidence

Harness: `src/migrate/{checkpoint,validate,cutover,lineage}.py` (+ `__main__.py` CLI) and
the bronze→silver runner `src/silver/from_bronze.py`. 38 new tests across
`tests/test_{silver_from_bronze,migrate_checkpoint,migrate_validate,migrate_cutover,migrate_lineage,migrate_cli}.py`
plus writer dedup/perf tests; full suite 252 passed. Docs: `docs/lineage.md`.

The real migration was run to completion on this machine (HITL):

- **AC#1 / alongside.** `python -m src.migrate validate` built scratch gold into
  `data/warehouse_scratch.duckdb` and opened the live warehouse `READ_ONLY`; the live
  warehouse was untouched until the explicit promote step.
- **Lineage / silver materialized offline (AC#6).** `silver_from_bronze` ledger run:
  success, 427 parts, rows_in=379,987 envelopes → 6,338,030 silver rows; `silver_legacy_union`
  ledger run: success, rows_in=3,348,004 → 5,779,367 rows across 2,041 partitions. Both
  network-free (a test makes `requests.get` raise during the rebuild). Bronze re-landed
  pages produced 38,000 duplicate CVE rows; the writer now collapses duplicate cve_ids
  (one-per-id, newest-wins) so silver holds 341,987 distinct CVEs, the union fills the gap
  to 342,061 = the checkpoint.
- **AC#2 / counts + AC#3 / md5.** Validation report: md5 key parity held exactly
  (cpe_dim 365,892 checked / 0 mismatches; cvss_dim 6,580 / 0). Counts came in as a
  **non-lossy superset** of the checkpoint, not an exact match — bronze was swept through
  2026-06-23 but the checkpoint froze at 2026-06-21, so the migrated star carries +113 CVEs
  (all published 2026-06-21..22) and 566 re-stamped CVEs (+40,705 CPE / +15,902 CVSS).
  Diff vs the live warehouse: **0 CVEs lost** (live ⊆ migrated). The exact-count gate
  fail-closed and **blocked** cutover (AC#2 working); after human review the operator
  accepted the fresher superset via the documented `--allow-superset` mode (counts ≥
  checkpoint, no loss, keys match) → RESULT: PASS.
- **AC#4 / human-gated promote + AC#5 / archive.** `python -m src.migrate promote --confirm
  --allow-superset` re-validated (PASS), then archived the five legacy store files
  (cve/cpe/cvss/dictionary stores + checkpoint, ~2 GB) into
  `data/archive/processed-20260625T181739Z/` (retained, not deleted) and atomically swapped
  the scratch build into `data/warehouse.duckdb`. Post-cutover live warehouse: cve_fact =
  342,174, cve_cpe_bridge = 2,487,615; scratch consumed; `data/processed/` store files moved out.
- **AC#7 / lineage roots.** `docs/lineage.md` documents "bronze begins at migration;
  pre-migration history roots at the mass-mod bronze capture" plus the offline rebuild and
  cutover procedure.

Performance note (surfaced at production scale): `write_silver` was O(months×rows) and used
a row-by-row `executemany`; both were fixed (single month-bucketing pass + DuckDB-native
NDJSON bulk load) so the bronze→silver rebuild runs in ~7 min and the legacy union in ~8.5 min.

## Blocked by

- Blocked by `issues/006-legacy-store-union-into-silver.md`
- Blocked by `issues/007-gold-reads-silver.md`

(Full-coverage validation also requires `issues/004-mass-mod-bronze-bootstrap-run.md` to have run.)

## User stories addressed

- User story 20
- User story 21
- User story 22
- User story 27
- User story 30
