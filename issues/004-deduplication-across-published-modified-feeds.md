## Parent PRD

`issues/prd.md`

## What to build

The merge logic that receives the same CVE from both the "published" and "modified" NVD feeds in a single run, compares their timestamps (`published` vs `lastModified`), keeps only the newest version, and ensures its associated CPE list reflects that version. No duplicate CVE IDs appear in the final stores.

## Acceptance criteria

- [ ] Given two CVE objects with identical `cve_id` but different timestamps, the pipeline selects the one with the later `lastModified` (or `published` if only published present) as the master record.
- [ ] The chosen record's CPE list is the one associated with that selected timestamp.
- [ ] The other record is discarded and does not appear in `cve_store.json` or contribute CPEs to `cpe_store.json`.
- [ ] Unit test covers scenarios: published newer, modified newer, equal timestamps (tie-break rule defined).
- [ ] Checkpoint updated appropriately after successful merge.

## Blocked by

- Blocked by `issues/003-replace-modified-cve-and-cpe-rows.md`

## User stories addressed

- User story 1
- User story 9