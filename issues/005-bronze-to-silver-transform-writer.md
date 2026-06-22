## Parent PRD

`issues/prd.md`

## What to build

Turn landed bronze into the typed silver tier.

Build a pure bronze→silver transform that maps a raw payload into typed record sets —
cve, cpe_match (including the preserved raw `criteria` plus the normalized identity
fields and version windows), cvss (one per version × scorer), reference
(url/source/tags), and cwe (id/type) — deterministically and without side effects.
Build a silver writer that upserts a batch of these rows into month-partitioned
Parquet, rewriting only the affected partition, deduplicating by natural key and
keeping the newer `last_modified` (mirroring today's replace-if-newer store
semantics). Malformed records are quarantined to a rejects dataset at this boundary
rather than failing the batch. The silver Parquet output is excluded from version
control.

See PRD sections **Solution → Silver**, **Implementation Decisions → Module —
bronze→silver transform** and **Module — silver writer**, and the data-quality gate.

## Acceptance criteria

- [ ] A pure transform maps raw payloads to typed cve/cpe_match/cvss/reference/cwe rows with no side effects.
- [ ] `criteria` is preserved on cpe_match alongside the normalized identity fields and version windows.
- [ ] Multi-version/multi-scorer CVSS expands to the expected one-row-per-version×scorer shape; references and CWEs explode correctly.
- [ ] Silver is written as month-partitioned Parquet; an update rewrites only the affected partition, not the whole dataset.
- [ ] Upsert deduplicates by natural key and retains the newer `last_modified` (replace-if-newer).
- [ ] Malformed records are quarantined to a rejects dataset; a single bad record does not block an otherwise-good batch.
- [ ] `data/silver/` is added to `.gitignore`.

## Blocked by

- Blocked by `issues/001-raw-fetch-split-bronze-landing.md`

## User stories addressed

- User story 2
- User story 14
- User story 15
- User story 16
- User story 26
