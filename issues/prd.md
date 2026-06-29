# PRD: KEV + EPSS + CWE Enrichment and Three Frontend-Driving Marts

## Problem Statement

I am building a frontend on top of the gold layer of my CVE warehouse, served from the
data marts. I want those marts to be genuinely useful to distinct cybersecurity
professions — vulnerability managers, threat-intelligence analysts, AppSec engineers, red
teamers, and GRC/risk owners — not just generic rollups.

Two things block that today:

1. **My only exploitation signal is weak.** The warehouse's sole "is this being
   exploited / is it dangerous in the wild" hint is `has_exploit_ref`, which is merely a
   *reference tag* assigned during NVD analysis. It says nothing about whether a
   vulnerability is *actually* known-exploited or *likely* to be exploited. Real
   prioritization (the daily job of a vuln manager or red teamer) needs CISA KEV
   (known-exploited, with regulatory remediation deadlines) and EPSS
   (exploitation-probability scores).

2. **Whole professions have no mart, and weaknesses are unreadable.** There is no
   weakness-class (CWE) mart at all, even though `cve_cwe_bridge` exists — so AppSec and
   threat-intel personas are unserved. There is no wide, denormalized one-row-per-CVE
   serving table for the frontend's search/list/detail pages, so the UI would have to
   re-join the star at request time. And `cwe_dim` carries only a bare `cwe_id`, so any
   weakness view would show `CWE-79` instead of `CWE-79: Cross-site Scripting`.

## Solution

Enrich the **silver** tier with three new external reference sources, then add the
signals they unlock to the **gold** star and build **three new marts**.

**Silver enrichment (three new CVE-/CWE-keyed reference datasets):**

- **CISA KEV** — the Known Exploited Vulnerabilities catalog (single bulk JSON feed,
  ~1,300 entries keyed by CVE). Carries both prioritization *signals* (known-exploited
  flag, date added, CISA due date, known-ransomware-campaign use) and *descriptive text*
  (vulnerability name, short description, required action).
- **EPSS** — the Exploit Prediction Scoring System daily scores (single bulk gzipped CSV
  from FIRST.org, one row per CVE: probability score + percentile). Stored as the
  **latest snapshot only**, consistent with the warehouse's current-state philosophy.
- **MITRE CWE catalog** — the static weakness dictionary (one-time-ish download, ~960
  entries) giving each `cwe_id` a human-readable name, abstraction level, and
  description, used to enrich `cwe_dim`.

Each is a flat, typed Parquet reference dataset under `data/silver/`, written atomically
exactly like the existing `cpe_dictionary/data.parquet`. Each is populated by its own
standalone, idempotent, ledger-recorded **refresh job**, run on its own schedule — out of
the steady-state bronze→silver→gold critical path, mirroring the CPE dictionary harvest.

**Gold enrichment:**

- Fold the KEV/EPSS scalar signals onto `cve_fact` (LEFT JOIN, like `headline_cvss`):
  `is_kev`, `kev_date_added`, `kev_due_date`, `known_ransomware_use`, `epss_score`,
  `epss_percentile`, `epss_score_date`.
- Add a `kev_dim` holding KEV's descriptive text, keyed by `cve_id`.
- Enrich `cwe_dim` with `cwe_name`, `abstraction`, and `description` (LEFT JOIN to the
  silver CWE catalog; CWE ids present in the bridge but absent from the catalog keep NULL
  attributes).

**Three new marts (registered in `MART_VIEWS`, built in `marts.sql`):**

- **`weakness_mart`** — per `(cwe_id, year)`: cve_count, avg/max severity, share in KEV,
  average EPSS, exploit-reference share, plus the enriched CWE name/abstraction. Serves
  AppSec engineers and threat intel; supports CWE-Top-25-style and trend views.
- **`cve_catalog_mart`** — wide, one-row-per-CVE serving table for the frontend's search,
  list, and detail pages: severity/vector/flags/counts, KEV/EPSS signals, a primary CWE,
  and DuckDB LIST columns (all `cwe_id`s, top vendors) so chips render without a join.
- **`remediation_mart`** — per `(published month × severity × patch availability)`:
  volume + avg severity, **plus** a KEV-overdue cohort (in KEV, past `due_date`, no patch
  reference) to size the urgent regulatory-deadline backlog. Serves vuln management and
  GRC.

## User Stories

1. As a vulnerability manager, I want each CVE flagged as known-exploited (CISA KEV), so
   that I can prioritize what attackers are actually using.
2. As a vulnerability manager, I want each CVE's CISA remediation due date, so that I can
   track regulatory deadlines.
3. As a vulnerability manager, I want a cohort of known-exploited CVEs that are past their
   due date with no patch reference, so that I can size my most urgent backlog.
4. As a vulnerability manager, I want EPSS probability scores on each CVE, so that I can
   prioritize likely-to-be-exploited vulnerabilities even before they reach KEV.
5. As a vulnerability manager, I want EPSS percentile alongside the raw score, so that I
   can set a relative threshold for triage.
6. As a red teamer, I want to filter for remotely exploitable CVEs that are known-exploited
   or high-EPSS, so that I can focus on realistic attack paths.
7. As a red teamer, I want CVEs flagged for known ransomware-campaign use, so that I can
   model high-impact scenarios.
8. As an AppSec engineer, I want a per-weakness mart with human-readable CWE names, so that
   I can see which weakness classes dominate without memorizing CWE numbers.
9. As an AppSec engineer, I want each weakness's average severity and KEV/EPSS exposure, so
   that I can target secure-coding training at the most dangerous classes.
10. As an AppSec engineer, I want weakness counts broken down by year, so that I can show a
    weakness class rising or falling over time.
11. As a threat-intelligence analyst, I want the top weakness classes per year, so that I
    can report on the evolving threat landscape.
12. As a threat-intelligence analyst, I want the share of each weakness class that is
    known-exploited, so that I can distinguish theoretical from active risk.
13. As a GRC/risk owner, I want a patch-backlog mart over time by severity, so that I can
    report whether remediation is keeping pace.
14. As a GRC/risk owner, I want the overdue-known-exploited cohort trended monthly, so that
    I can demonstrate compliance posture to auditors.
15. As a frontend engineer, I want a wide one-row-per-CVE catalog table, so that list,
    search, and detail pages render without joining the star at request time.
16. As a frontend engineer, I want the catalog's multi-valued fields (CWEs, vendors) as
    list columns, so that I can render chips directly.
17. As a frontend engineer, I want KEV descriptive text (vulnerability name, short
    description, required action) available for a CVE detail page.
18. As a security analyst, I want CVEs with no KEV/EPSS data to still appear (NULL signals,
    not dropped), so that coverage gaps stay visible rather than silently truncating data.
19. As a data/platform engineer, I want KEV/EPSS/CWE ingested as standalone refresh jobs,
    so that their daily cadence is decoupled from the NVD sweep.
20. As a data/platform engineer, I want each refresh job recorded to the runs ledger, so
    that I can audit when each external source was last updated.
21. As a data/platform engineer, I want the refresh jobs to be idempotent and re-runnable,
    so that a failed or interrupted refresh is safe to retry.
22. As a data/platform engineer, I want the new sources stored as silver Parquet like every
    other dataset, so that the gold build reads silver only (no new store formats).
23. As a data/platform engineer, I want EPSS filtered to CVEs already in the warehouse, so
    that the dataset stays lean and consistent with the referenced-only philosophy.
24. As a data/platform engineer, I want the whole warehouse to still rebuild atomically in
    one transaction, so that a mid-build failure rolls back to the prior good warehouse.

## Implementation Decisions

**External source clients (extraction layer; pure HTTP + parse, no persistence):**

- Three new clients fetch and normalize each feed, reusing the existing
  exponential-backoff/`Retry-After` request helper already used by the CVE and CPE APIs.
- KEV, EPSS, and CWE are each a **single bulk download**, not a per-record harvest, so the
  sliding-window failure-rate circuit breaker used by the CPE harvest is **not** needed;
  retry on the single request suffices.
- KEV client parses the CISA JSON into per-CVE records: cve_id, vendor/project, product,
  vulnerability name, date added, short description, required action, due date,
  known-ransomware-campaign-use flag.
- EPSS client downloads and decompresses the daily gzipped CSV, skips the model-version /
  score-date comment header, and yields `{cve_id, epss_score, epss_percentile,
  score_date}` records.
- CWE client downloads the MITRE CWE list CSV and yields `{cwe_id, name, abstraction,
  description}` records, normalizing the id to the warehouse's `CWE-<n>` form.

**Silver reference writers (typed atomic Parquet, mirroring the CPE dictionary writer):**

- Three writers persist each source as a single flat Parquet file:
  `data/silver/kev/data.parquet`, `data/silver/epss/data.parquet`,
  `data/silver/cwe_catalog/data.parquet`.
- Each defines an explicit per-column schema and always writes a typed file (even when
  empty) so the gold build can `read_parquet` it unconditionally and a CVE/CWE with no
  entry simply LEFT JOINs to NULL.
- Writes are atomic (temp file + `os.replace`).
- These are reference datasets, **not** month-partitioned (consistent with
  `cpe_dictionary`), because they are keyed by CVE / CWE, not by published month.

**Refresh orchestrators (standalone jobs, mirroring the dictionary harvest):**

- Three runnable modules (`python -m ...`) each: fetch via the client, write via the
  silver writer, and record one row to the runs ledger under a distinct stage name
  (e.g. `kev_refresh`, `epss_refresh`, `cwe_refresh`).
- All three are **full-snapshot replace** and idempotent: each run rewrites the whole
  reference Parquet from the freshly fetched feed, so re-running is always safe. (KEV and
  EPSS are small enough to replace wholesale; this is simpler and more correct than
  incremental merge for sources that publish a complete snapshot each time.)
- EPSS is **filtered to CVE ids already present in silver** at write time, keeping the
  dataset scoped to the warehouse; CVEs ingested later pick up EPSS on the next refresh.
- EPSS keeps the **latest snapshot only** (no dated history rows).
- These jobs are **not** in the steady-state critical path; they run on their own
  schedule, decoupled from the NVD sweep.

**Gold star changes (silver-reading build):**

- `cve_fact` gains, folded in via LEFT JOIN to the silver KEV/EPSS Parquet (like the
  existing headline-CVSS fold): `is_kev` (boolean, derived from KEV presence),
  `kev_date_added`, `kev_due_date`, `known_ransomware_use`, `epss_score`,
  `epss_percentile`, `epss_score_date`. CVEs absent from a feed get FALSE/NULL.
- KEV dates are carried as raw `DATE` attributes (not role-played `date_dim` keys), so
  SLA/overdue math is exact and `date_dim`'s published/last-modified coverage span is not
  disturbed.
- New `kev_dim` keyed by `cve_id` holds KEV's descriptive text (vulnerability name, short
  description, required action) for the detail page, keeping `cve_fact` lean.
- `cwe_dim` is enriched: LEFT JOIN to the silver CWE catalog adds `cwe_name`,
  `abstraction`, `description`; `cwe_id`s present in the bridge but absent from the catalog
  keep NULL attributes. (This reverses the earlier "cwe_dim stays a bare cwe_id" decision,
  now that a weakness mart needs readable names.)
- `STAR_TABLES` gains `kev_dim`.

**Marts (`marts.sql`, registered in `MART_VIEWS`):**

- `weakness_mart`: grain `(cwe_id, year)` over `cve_cwe_bridge → cve_fact → date_dim`,
  joined to the enriched `cwe_dim` for the name/abstraction; measures include cve_count,
  avg/max base_score, KEV share, average EPSS, exploit-reference share.
- `cve_catalog_mart`: one row per CVE off `cve_fact`, adding a primary CWE and DuckDB LIST
  columns (all `cwe_id`s; top vendors via `cve_cpe_bridge → cpe_dim`), reusing the
  existing tags-as-LIST idiom. KEV/EPSS signals included.
- `remediation_mart`: grain `(published month × severity × has_patch_ref ×
  has_vendor_advisory)` with volume + avg severity, plus a KEV-overdue cohort measure
  (in KEV, `kev_due_date` past, no patch reference).
- All marts continue to keep NULL-signal rows (no Primary CVSS, no KEV/EPSS) rather than
  dropping them, so coverage gaps stay visible.

**Build/transaction model (unchanged):**

- Gold still builds the star + marts in a single transaction so the warehouse rebuilds
  atomically; the new silver reads are added to the existing silver-reading schema.
- The new sources are silver-resident, so only the silver-reading gold build is touched;
  the legacy JSON-store gold build is **not** back-ported (see Out of Scope).

## Testing Decisions

A good test asserts **external behavior** through a module's public interface, not its
internal mechanics. It should survive a reasonable refactor of the implementation.

Modules to be tested (all four categories confirmed):

- **External clients** (`kev_feed`, `epss_feed`, `cwe_catalog`) — unit-tested with
  **mocked HTTP**, mirroring the existing retry-logic tests. Cover: correct parse of a
  representative feed payload, the gzipped-CSV decode + header skip for EPSS, the CWE-id
  normalization, empty/missing responses → empty result, and retry on transient failure.
- **Silver writers** (`kev`, `epss`, `cwe_catalog`) — mirror the CPE dictionary writer
  tests: a populated catalog round-trips through Parquet with the expected schema/types,
  an **empty** catalog still writes a typed zero-row file, and the write is atomic. The
  EPSS writer's **filter-to-known-CVEs** behavior is asserted here.
- **Refresh orchestrators** (`refresh_kev`, `refresh_epss`, `refresh_cwe`) — end-to-end
  with **injected fakes** for the client and a temp silver root: assert full-snapshot
  replace / idempotency (re-running yields the same dataset), EPSS filtering against a
  seeded silver `cve` dataset, and that a runs-ledger row is recorded.
- **Gold star + marts** — built in **DuckDB `:memory:`**, mirroring the existing
  silver-reading warehouse tests. Assert: the new `cve_fact` columns and `kev_dim` /
  enriched `cwe_dim` populate correctly from seeded silver Parquet; CVEs absent from
  KEV/EPSS fold to FALSE/NULL (not dropped); each mart's grain is correct; the KEV-overdue
  cohort and weakness KEV/EPSS measures compute as expected.

Prior art to follow: the HTTP-mocking retry tests, the CPE-dictionary writer tests, the
dictionary-harvest orchestrator tests, and the in-memory silver→gold warehouse tests.

## Out of Scope

- **EPSS history / trend-over-time.** Only the latest EPSS snapshot is stored; dated
  history is explicitly excluded (keeps the warehouse current-state).
- **Back-porting the new sources to the legacy JSON-store gold build.** The steady-state
  pipeline reads silver; the JSON build is pre-migration and will not gain KEV/EPSS/CWE.
- **Folding KEV/EPSS into the steady-state critical path.** They are standalone scheduled
  refresh jobs.
- **The frontend itself.** This PRD delivers the marts that drive it, not the UI.
- **Additional marts** beyond the three named (e.g. an NVD-freshness/operational mart) —
  deferred.
- **Full MITRE CWE relationship graph** (parent/child, view hierarchies). Only the flat
  name/abstraction/description per CWE is ingested.
- **Per-CVE EPSS via the FIRST.org API.** The bulk daily CSV is the source; the per-CVE
  API is not used.

## Further Notes

- Canonical feed sources: CISA KEV `known_exploited_vulnerabilities.json`; FIRST.org EPSS
  daily `epss_scores-YYYY-MM-DD.csv.gz`; MITRE CWE list CSV. Each should be overridable via
  an environment variable, consistent with how `NVD_API_URL` / `NVD_CPE_API_URL` are
  configured.
- KEV and EPSS are public and require no API key; the existing optional `NVD_API_KEY` is
  unrelated to them.
- Suggested build order: (1) silver writers + clients per source, (2) refresh
  orchestrators + ledger stages, (3) gold star changes (`cve_fact` fold-in, `kev_dim`,
  enriched `cwe_dim`), (4) the three marts + `MART_VIEWS`, (5) tests across all four
  categories, (6) docs (ERD, CONTEXT, lineage, operations) refresh.
- Documentation to update on completion: the warehouse ERD (new `kev_dim`, enriched
  `cwe_dim`, new `cve_fact` columns, three marts), the lineage doc (three new
  silver→gold paths), and the operations doc (the three refresh jobs and their schedule).
