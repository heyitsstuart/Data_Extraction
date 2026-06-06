## Parent PRD

`issues/prd.md`

## What to build

Record the assignment confidence of each weakness by carrying the CWE type
(Primary/Secondary) through to the bridge.

See the PRD `cve_cwe_bridge` definition. End-to-end: extraction maps each weakness to
`{cwe_id, type}` instead of a bare id; the CVE store nests CWEs as these records and the
JSON schema is updated; and `cve_cwe_bridge` gains `cwe_type`.

## Acceptance criteria

- [ ] Extraction emits CWEs as `{cwe_id, type}` records (type = Primary/Secondary).
- [ ] The CVE store nests CWEs as `{cwe_id, type}`; the JSON schema is updated and validation passes before write.
- [ ] `cve_cwe_bridge` carries `cwe_type`; `cwe_dim` remains bare `cwe_id`.
- [ ] Referential integrity holds between `cve_cwe_bridge` and `cwe_dim`.
- [ ] Tests cover the extraction mapping and the warehouse (`cwe_type` passthrough, dim/bridge integrity).

## Blocked by

- Blocked by `issues/001-star-skeleton-naming-marts-harness.md`

## User stories addressed

Reference by number from the parent PRD:

- User story 20
- User story 28 (CVE)
