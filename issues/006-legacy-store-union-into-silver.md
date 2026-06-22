## Parent PRD

`issues/prd.md`

## What to build

Guarantee complete silver coverage by filling the gaps the mass-mod sweep does not
touch.

A mass modification is large but rarely literally 100%. Any CVE the modified-feed
bootstrap (slice 004) did not capture is already present in the existing JSON stores
from the prior month of running. Union those CVEs into silver (transformed to the
same typed shape), so silver coverage is complete. These rows lack `criteria`
initially — that is expected; they are completed later by ordinary harvest. The union
must not duplicate CVEs already present in silver from bronze.

See PRD sections **Solution → fill the remainder from existing stores** and
**Implementation Decisions → Bronze bootstrap strategy**.

## Acceptance criteria

- [ ] CVEs present in the legacy JSON stores but absent from bronze-derived silver are added to silver in the same typed shape.
- [ ] The union does not duplicate CVEs already present in silver (dedupe by natural key, newer wins).
- [ ] Rows sourced from the legacy stores have null `criteria`, and this is acknowledged/recorded as expected for later harvest.
- [ ] After the union, silver coverage matches the full set of CVEs known across bronze + legacy stores.

## Blocked by

- Blocked by `issues/005-bronze-to-silver-transform-writer.md`

## User stories addressed

- User story 17
