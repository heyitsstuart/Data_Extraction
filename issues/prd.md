# PRD: Comprehensive CVE Star-Schema Warehouse + Marts

## Problem Statement

The current DuckDB warehouse is a thin star schema that under-uses the data NVD
actually provides, and the extraction pipeline discards most of it before it ever
reaches the JSON stores. As a result the warehouse cannot answer the analytical and
research questions I care about:

- **Vulnerability trends over time** — I can only trend on `published`/`last_modified`;
  there is no record of when *I* first ingested a CVE, so disclosure-to-analysis lag
  and ingestion velocity can't be measured.
- **Vendor/product risk profiling** — products are reduced to parsed CPE tokens with no
  human-readable title and **no version ranges**, so "which versions of product X are
  vulnerable" is unanswerable.
- **Threat & exploitability intel** — references are flattened to bare URLs, dropping the
  NVD tags (`Patch`, `Exploit`, `Vendor Advisory`, …) and source, so "does a patch/exploit
  exist" can't be queried.
- **Scoring methodology research** — only CVSS v3.1 is captured, only 6 of its fields, and
  only one scorer. There is no way to compare v2/v3.0/v3.1/v4.0, Primary vs Secondary, or
  the exploitability/impact subscores and full vector.

The existing `fact_cve` is also a 1-row-per-CVE table with no additive measures — modeled
as a fact but really a dimension — and there is no layered structure from which to build
targeted analytical outputs.

## Solution

Re-model the **entire pipeline**, from extraction through to the warehouse, and introduce a
**two-layer warehouse**:

1. **Core layer — a single-fact star schema** (few, information-dense tables) that is the
   integrated source of truth. It captures everything NVD gives us without dropping data.
2. **Marts layer — targeted, derived tables** built as thin projections off the star, one
   per analytical goal, cheap to rebuild and extend.

The model is **current-state with first-seen tracking** (one row per CVE reflecting its
latest values, plus a set-once `first_ingested` timestamp) — not full revision history.

Table naming uses the suffix convention `*_fact`, `*_dim`, `*_bridge` (snake_case).

### Core star schema

- **`cve_fact`** — grain: 1 row per CVE. Headline CVSS measures (from the **Primary**
  scorer), count measures (`product_count`, `cwe_count`, `reference_count`), boolean flags
  (`has_patch_ref`, `has_exploit_ref`, `has_vendor_advisory`, `is_rejected`), degenerate
  attributes (`vuln_status`, `source_identifier`, `description`), and role-playing date FKs
  (`published`, `first_ingested`, `last_modified`).
- **`date_dim`** — gap-free calendar, role-played by the three CVE dates.
- **`cpe_dim`** — the 8 normalized CPE identity fields + `cpe_title` and `is_deprecated`
  (from the NVD CPE dictionary). Hash key (md5 of identity fields), consistent with current
  product keying.
- **`cwe_dim`** — bare `cwe_id` (no external MITRE catalog).
- **`cvss_dim`** — distinct CVSS profiles, hash-keyed on `cvss_version` + vector. Holds
  `cvss_version`, `vector_string`, `attack_vector`, `attack_complexity`,
  `privileges_required`, `user_interaction`, `scope`, confidentiality/integrity/availability
  impacts, `base_severity`, and the deterministic scores (`base_score`,
  `exploitability_score`, `impact_score`). Cardinality is bounded because scores are a
  deterministic function of version + vector.
- **`cve_cpe_bridge`** — `cve_id`, `cpe_key`, version-window fields
  (`version_start_including/excluding`, `version_end_including/excluding`), `is_vulnerable`.
- **`cve_cwe_bridge`** — `cve_id`, `cwe_id`, `cwe_type` (Primary/Secondary).
- **`cve_cvss_bridge`** — `cve_id`, `cvss_key`, `source_type` (Primary/Secondary),
  `source_identifier`. Resolves the many-to-many (one CVE → many version×scorer scores).
- **`cve_reference_bridge`** — `cve_id`, `url`, `source`, `tags` (DuckDB LIST).

### Marts layer

Thin `CREATE OR REPLACE … AS SELECT` projections off the star, e.g.:
`mart_severity_trends`, `mart_vendor_risk`, `mart_cvss_methodology`, `mart_exploitability`.

## User Stories

1. As a security analyst, I want one row per CVE in `cve_fact` including CVEs with no CPE and
   no CVSS, so that counts and coverage are never silently truncated.
2. As a security analyst, I want the headline CVSS score on `cve_fact` to come from the
   **Primary** scorer, so that the single-table score reflects the authoritative rating.
3. As a security analyst, I want the headline score to prefer the **newest** Primary version
   (v4.0 → v3.1 → v3.0 → v2.0) when multiple Primary versions exist, so that the headline
   reflects the most current methodology.
4. As a security analyst, I want the headline columns to be `NULL` when a CVE has no Primary
   score in any version, so that aggregates ignore them and I am not misled by a Secondary
   score promoted to "headline".
5. As a researcher, I want every CVSS record (v2.0/v3.0/v3.1/v4.0, Primary and Secondary)
   retained in `cvss_dim` + `cve_cvss_bridge`, so that I can compare scoring across versions
   and scorers even when it is not the headline.
6. As a researcher, I want CVSS exploitability and impact subscores and the full vector
   string captured, so that I can analyze score composition, not just the base score.
7. As a researcher, I want `scope` and the confidentiality/integrity/availability impact
   metrics captured, so that I can study impact patterns across weaknesses.
8. As an analyst, I want a set-once `first_ingested` timestamp per CVE that is never
   overwritten on later modifications, so that I can measure disclosure-to-ingestion and
   analysis lag.
9. As an analyst, I want `published`, `first_ingested`, and `last_modified` to all resolve to
   `date_dim`, so that I can trend on any of the three against a gap-free calendar.
10. As an analyst, I want a gap-free `date_dim` spanning the full data range, so that
    time-series never skip empty periods.
11. As an analyst, I want `vuln_status` (Analyzed / Awaiting Analysis / Modified / Rejected)
    on `cve_fact`, so that I can filter or trend by NVD analysis state.
12. As an analyst, I want an `is_rejected` flag, so that I can exclude rejected CVEs from risk
    counts without parsing status strings.
13. As an analyst, I want `source_identifier` (the CNA/source) on `cve_fact`, so that I can
    attribute CVEs to their reporting source.
14. As a product risk analyst, I want `cpe_dim` to carry a human-readable `cpe_title`, so that
    reports show real product names rather than parsed tokens.
15. As a product risk analyst, I want `is_deprecated` on `cpe_dim`, so that I can distinguish
    current products from deprecated CPE entries.
16. As a product risk analyst, I want version-window fields on `cve_cpe_bridge`
    (`version_start_including/excluding`, `version_end_including/excluding`), so that I can
    determine which versions of a product a CVE affects.
17. As a product risk analyst, I want shared products deduplicated into a single `cpe_dim`
    row with multiple bridge rows, so that vendor/product counts are accurate.
18. As a threat analyst, I want references modeled as `{url, source, tags}` in
    `cve_reference_bridge`, so that I can find advisories, patches, and exploits by tag.
19. As a threat analyst, I want `has_patch_ref`, `has_exploit_ref`, and `has_vendor_advisory`
    boolean flags on `cve_fact`, so that common "is there a patch/exploit" queries hit one
    table without unnesting.
20. As a weakness researcher, I want `cve_cwe_bridge` to record `cwe_type`
    (Primary/Secondary), so that I can weight or filter weaknesses by assignment confidence.
21. As an analyst, I want `product_count`, `cwe_count`, and `reference_count` measures on
    `cve_fact`, so that I can rank CVEs by breadth without joining the bridges.
22. As an analyst, I want a `mart_severity_trends` table, so that I can chart severity/volume
    over time without writing the underlying joins each time.
23. As an analyst, I want a `mart_vendor_risk` table, so that I can rank vendors/products by
    vulnerability counts and severity.
24. As a researcher, I want a `mart_cvss_methodology` table, so that I can compare scoring
    across versions and scorers directly.
25. As a threat analyst, I want a `mart_exploitability` table, so that I can study attack
    vectors and patch/exploit availability together.
26. As a maintainer, I want the whole warehouse rebuilt inside a single transaction, so that a
    mid-build failure rolls back to the prior good warehouse.
27. As a maintainer, I want the load to be a full, idempotent rebuild, so that re-running it
    produces identical results.
28. As a maintainer, I want all enriched records validated against JSON schemas before the
    stores are written, so that malformed data never reaches the warehouse.
29. As a maintainer, I want the CPE dictionary harvest to reuse the existing retry/backoff
    behavior, so that NVD rate limits are respected.
30. As a maintainer, I want the load step to remain decoupled from extraction, so that I can
    rebuild the warehouse from the current stores without hitting any API.
31. As an analyst, I want missing data represented as `NULL` rather than sentinel values, so
    that aggregates behave correctly and coverage is countable.

## Implementation Decisions

### Scope and architecture
- **Full-pipeline re-model**: extraction, transform, stores, schema validation, warehouse,
  and a new marts layer are all in scope.
- **Two layers**: a single-fact star core (source of truth) and a derived marts layer.
- **Current-state + first-seen**: no full revision history / SCD. `first_ingested` is the
  only new temporal signal and is set once.
- **Naming convention**: `*_fact`, `*_dim`, `*_bridge`, snake_case.

### Headline CVSS rule (confirmed)
- Headline measures on `cve_fact` come from the **Primary** scorer only.
- If multiple Primary versions exist, choose the **newest** (v4.0 → v3.1 → v3.0 → v2.0).
- If **no** Primary score exists in any version, headline columns are `NULL`. No fallback to
  Secondary. The full set of scores (including Secondary) remains in `cvss_dim` via
  `cve_cvss_bridge`.

### Modules to build/modify (interfaces described behaviorally)
- **CVSS extractor (modified)** — input: a raw CVE; output: a list of CVSS records, one per
  (CVSS version × scorer type), each carrying version, scorer type, source identifier, the
  full vector, the categorical metrics (AV/AC/PR/UI/scope/C/I/A), severity, and the
  base/exploitability/impact scores. Replaces the prior single-v3.1-dict behavior.
- **Headline CVSS selector (new, pure function)** — input: a CVE's list of CVSS records;
  output: the single Primary/newest record, or `None`. Pure decision logic, no I/O.
- **CPE extractor (modified)** — input: a raw CVE; output: a list of records combining the
  CPE criteria string with its version-window fields (start/end including/excluding) and the
  `vulnerable` flag.
- **Reference extractor (new, extracted from the CVE transform)** — input: a raw CVE; output:
  a list of `{url, source, tags}` records.
- **CPE dictionary client (new)** — input: CPE names; output: a mapping of name →
  `{title, deprecated}`, harvested from the NVD CPE API and persisted to a dictionary store.
  Reuses the existing retry/backoff approach.
- **Store update logic (modified)** — `CVEStore.bulk_update` sets `first_ingested` once on
  first append and never overwrites it on later (newer) replacements; CVSS is stored as
  multiple records per CVE rather than one.
- **Warehouse builder (rewritten)** — renders and executes the new star-schema SQL plus the
  marts SQL inside a single transaction from the JSON stores; returns per-table row counts.

### Schema / store changes
- `cve_store` records gain `vuln_status`, `source_identifier`, `first_ingested`; `references`
  becomes a list of `{url, source, tags}`; `cwe` becomes a list of `{cwe_id, type}`.
- `cvss_store` becomes multi-row per CVE, each row carrying version, scorer type, source
  identifier, vector, full categorical metrics, severity, and the three scores.
- `cpe_store` records gain version-window fields.
- A new CPE dictionary store holds `{cpe_name → title, deprecated}`.
- JSON schemas are updated to match (CVE, CPE, CVSS) and a new schema added for the CPE
  dictionary store. Validation remains a pre-write gate.

### Warehouse contracts
- Build is a **full, idempotent rebuild in one transaction**; failure rolls back.
- Keys: natural where clean (`cwe_id`, `date_key`); deterministic md5 hashes for `cpe_dim`
  and `cvss_dim`, recomputed identically in their bridges.
- Missing data is `NULL`, never a sentinel.
- The load remains decoupled from extraction (no API calls during load).
- Marts are `CREATE OR REPLACE … AS SELECT` projections off the star, rebuilt with it.

## Testing Decisions

A good test asserts **external, observable behavior** through a module's public interface, not
its internal implementation. Tests use small, hand-built fixtures and avoid touching the real
`data/processed/` directory or the on-disk warehouse.

Modules to be tested:
- **CVSS extractor** — given raw NVD `metrics` containing multiple versions and both scorer
  types, asserts one record per (version × scorer) with the expected fields; asserts behavior
  when only some versions are present and when none are.
- **Headline CVSS selector** — pure-function tests: Primary preferred; newest Primary version
  chosen when several exist; `None`/NULL when no Primary; Secondary ignored for the headline.
- **CPE extractor** — asserts version-window fields are captured from `cpeMatch` and that
  non-vulnerable entries are handled per the existing rule.
- **CVEStore first-ingested behavior** — using `InMemoryBackend`, asserts `first_ingested` is
  set on first append and preserved (not overwritten) when a newer version replaces the
  record; asserts multi-record CVSS is stored/replaced correctly.
- **CPE dictionary client** — HTTP mocked, asserts titles/deprecation are parsed and that
  retry/backoff is exercised on retryable statuses.
- **Warehouse star + marts** — built in an in-memory DuckDB from tiny JSON fixtures: asserts
  row counts and grains, referential integrity across all bridges, `cpe_dim`/`cvss_dim`
  dedup, headline = Primary/newest (and NULL when no Primary), version-window passthrough,
  reference tags/flags, role-playing date keys, gap-free `date_dim`, load idempotency, and
  that each mart returns the expected shaped rows.

Prior art in the codebase:
- `tests/test_load_warehouse.py` — in-memory DuckDB, tiny JSON fixtures, row-count /
  referential-integrity / dedup / NULL-handling / idempotency assertions. The model for the
  new warehouse and mart tests.
- `tests/test_cve_store.py`, `tests/test_incremental_append.py`,
  `tests/test_replace_modified_cve.py` — `InMemoryBackend` with `saved_calls` assertions. The
  model for the first-ingested and multi-CVSS store tests.
- `tests/test_retry_logic.py` — mocked HTTP with retry/backoff. The model for the CPE
  dictionary client tests.
- `tests/test_merger_dedup.py`, `tests/test_pipeline.py` — transform/orchestration behavior.

The developer confirmed the module split and the test coverage list above.

## Out of Scope

- **Full revision history / SCD** — only current state plus set-once `first_ingested` is
  modeled. Tracking every score/status change over time is explicitly not in scope.
- **MITRE CWE catalog ingestion** — `cwe_dim` stays as bare `cwe_id`; no names/categories.
- **A separate CVSS *fact* table** — multi-version CVSS is modeled as `cvss_dim` +
  `cve_cvss_bridge`, keeping a single central fact.
- **A normalized reference-tag dimension/bridge** — tags are a LIST on
  `cve_reference_bridge` plus boolean flags on `cve_fact`; tag-level normalization is deferred.
- **Snowflaking `vuln_status` / `source_identifier`** into their own dims — they remain
  degenerate attributes on `cve_fact` for now.
- **Backfilling history** for CVEs already in the store that predate `first_ingested`
  tracking (their `first_ingested` will be set when first re-seen after this change ships).
- Changing the incremental fetch windowing, the NVD CVE API contract, or the on-disk
  warehouse location.

## Further Notes

- CVSS scores are a deterministic function of version + vector, which is why `cvss_dim` has
  bounded cardinality and is a legitimate dimension (mirroring the existing md5 product key)
  rather than measures hidden in a dimension.
- The CPE dictionary harvest is the only new rate-limited API dependency; it should be run /
  refreshed as slow-changing reference data and persisted, so the warehouse load stays
  decoupled and API-free.
- Suggested phasing for implementation: (1) extraction & transform enrichment + headline
  selector, (2) stores + schema validation + set-once `first_ingested`, (3) CPE dictionary
  client, (4) star-schema SQL, (5) marts, (6) tests + `CONTEXT.md` refresh. Each phase is
  independently reviewable.
- `CONTEXT.md` and the schema/store documentation will need updating to reflect the new model
  once implemented.
