## Parent PRD

`issues/prd.md`

## What to build

Push CVSS all the way through the pipeline so that **every** CVSS record is captured
(v2.0 / v3.0 / v3.1 / v4.0, both Primary and Secondary scorers), modeled as
`cvss_dim` + `cve_cvss_bridge`, with the **Primary** headline folded onto `cve_fact`.

See the PRD "Headline CVSS rule" and the `cvss_dim` / `cve_cvss_bridge` definitions.
End-to-end: the CVSS extractor returns one record per (version × scorer) carrying the
full vector, the categorical metrics (AV/AC/PR/UI/scope/C/I/A), severity, and the
base/exploitability/impact scores; a pure headline selector chooses the Primary/newest
record; the CVSS store becomes multi-row per CVE; `CVEStore` stores/replaces multiple
CVSS records per CVE; the warehouse builds `cvss_dim` (hash-keyed on version + vector)
and `cve_cvss_bridge` (with `source_type`, `source_identifier`); `cve_fact` carries the
Primary headline measures; and `mart_cvss_methodology` is added.

## Acceptance criteria

- [ ] The CVSS extractor emits one record per (CVSS version × scorer type) with version, scorer type, source identifier, vector string, AV/AC/PR/UI/scope/C/I/A, severity, and base/exploitability/impact scores.
- [ ] The headline selector is a pure function returning the Primary scorer's record, preferring the newest version (v4.0 → v3.1 → v3.0 → v2.0), or `None` when no Primary exists.
- [ ] `cve_fact` headline columns reflect the selector output and are `NULL` when no Primary score exists (no Secondary fallback).
- [ ] `cvss_dim` holds distinct CVSS profiles (bounded cardinality) hash-keyed on version + vector; the key is recomputed identically in `cve_cvss_bridge`.
- [ ] `cve_cvss_bridge` links each CVE to all its CVSS records with `source_type` and `source_identifier`; referential integrity holds.
- [ ] The CVSS JSON schema is updated and validation passes before write.
- [ ] `mart_cvss_methodology` returns version/scorer comparison rows.
- [ ] Tests cover the extractor (multi-version/scorer), the headline selector (pure), `CVEStore` multi-CVSS store/replace, and the warehouse (`cvss_dim`/bridge, headline rule, NULL handling).

## Blocked by

- Blocked by `issues/001-star-skeleton-naming-marts-harness.md`

## User stories addressed

Reference by number from the parent PRD:

- User story 2
- User story 3
- User story 4
- User story 5
- User story 6
- User story 7
- User story 24
- User story 28 (CVSS)
- User story 31 (CVSS)
