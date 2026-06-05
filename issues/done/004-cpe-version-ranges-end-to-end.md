## Parent PRD

`issues/prd.md`

## What to build

Capture the affected-version windows for each CVE-product link so "which versions of
product X are vulnerable" becomes answerable.

See the PRD `cve_cpe_bridge` definition. End-to-end: the CPE extractor captures the
version-window fields (`versionStartIncluding/Excluding`,
`versionEndIncluding/Excluding`) and the `vulnerable` flag alongside the CPE criteria;
the CPE store and its JSON schema gain these fields; and `cve_cpe_bridge` carries the
version windows and `is_vulnerable`.

## Acceptance criteria

- [ ] The CPE extractor returns, per match, the CPE criteria plus version-window fields and the `vulnerable` flag.
- [ ] The CPE store records and JSON schema include the version-window fields; validation passes before write.
- [ ] `cve_cpe_bridge` carries `version_start_including/excluding`, `version_end_including/excluding`, and `is_vulnerable`.
- [ ] `cpe_dim` dedup is unaffected (version windows live on the bridge, not the dim).
- [ ] Tests cover the extractor (range capture, vulnerable handling) and the warehouse (version-window passthrough on the bridge).

## Blocked by

- Blocked by `issues/001-star-skeleton-naming-marts-harness.md`

## User stories addressed

Reference by number from the parent PRD:

- User story 16
- User story 28 (CPE)
