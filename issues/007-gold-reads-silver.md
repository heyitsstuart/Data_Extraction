## Parent PRD

`issues/prd.md`

## What to build

Point the existing DuckDB warehouse at silver, preserving its design.

Change the gold build to read silver Parquet instead of the JSON stores — a near 1:1
`read_json_auto` → `read_parquet` swap — while keeping the two-layer star + marts
structure, the single-transaction idempotent rebuild, the `*_fact`/`*_dim`/`*_bridge`/
`*_mart` naming, the deterministic md5 keys, the conformed gap-free date dimension,
bridge-carried relationship attributes, the headline CVSS rule, and the no-API-at-load
property. Build into a scratch warehouse so the live warehouse is untouched.

See PRD sections **Solution → Gold** and **Implementation Decisions → Module — gold
builder**.

## Acceptance criteria

- [ ] The star and marts build by reading silver Parquet; no JSON-store reads remain in the gold build.
- [ ] The star/marts shape (tables, columns, keys) is unchanged from the current warehouse.
- [ ] The build remains a single-transaction, idempotent rebuild that makes no API calls.
- [ ] md5 surrogate keys are computed identically to the current build (parity verifiable).
- [ ] The build targets a scratch warehouse, leaving the live warehouse authoritative.

## Blocked by

- Blocked by `issues/005-bronze-to-silver-transform-writer.md`

## User stories addressed

- User story 18
- User story 19
