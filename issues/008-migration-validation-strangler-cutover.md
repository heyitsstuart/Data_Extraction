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

- [ ] The harness builds the new tier alongside the live warehouse without disturbing it.
- [ ] Migrated star record counts reproduce the checkpoint's CVE / CPE / CVSS totals; a mismatch blocks cutover.
- [ ] md5 key parity is spot-checked against the legacy warehouse and holds.
- [ ] Cutover promotes the new tier only after validation passes (human-reviewed).
- [ ] The legacy JSON stores are archived (retained, not deleted) on successful cutover.
- [ ] Live lineage is demonstrated: silver rebuilt from bronze, gold rebuilt from silver, with no network calls.
- [ ] Lineage roots are documented.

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
