## Parent PRD

`issues/prd.md`

## What to build

Add the temporal and state attributes that power trend analysis: a set-once
`first_ingested` timestamp, NVD `vuln_status` / `source_identifier`, an `is_rejected`
flag, and a `mart_severity_trends` table.

See the PRD "Current-state + first-seen" decision and the `cve_fact` definition.
End-to-end: extraction retains `vulnStatus` and `sourceIdentifier`; `CVEStore` sets
`first_ingested` once on first append and never overwrites it when a newer version
replaces the record; the CVE JSON schema gains the new fields; `cve_fact` gains the
`first_ingested` date role (resolving to `date_dim`), `vuln_status`,
`source_identifier`, and `is_rejected`; and `mart_severity_trends` is added.

## Acceptance criteria

- [ ] Extraction retains `vulnStatus` and `sourceIdentifier` on the CVE record.
- [ ] `CVEStore` sets `first_ingested` on first append and preserves it unchanged when a strictly-newer version replaces the record.
- [ ] The CVE JSON schema is updated for `first_ingested`, `vuln_status`, `source_identifier`; validation passes before write.
- [ ] `cve_fact` exposes `first_ingested` as a third role-playing date FK into `date_dim`, completing published / first_ingested / last_modified.
- [ ] `cve_fact` carries `vuln_status`, `source_identifier`, and a derived `is_rejected` flag.
- [ ] `mart_severity_trends` returns severity/volume-over-time rows.
- [ ] Tests cover the set-once `first_ingested` behavior (via `InMemoryBackend`) and the warehouse (date roles, status/source/rejected, mart shape).

## Blocked by

- Blocked by `issues/001-star-skeleton-naming-marts-harness.md`

## User stories addressed

Reference by number from the parent PRD:

- User story 8
- User story 9 (completes — first_ingested role)
- User story 11
- User story 12
- User story 13
- User story 22
- User story 28 (CVE)
