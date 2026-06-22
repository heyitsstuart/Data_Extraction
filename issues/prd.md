# PRD: Migration to a Bronze / Silver / Gold (Medallion) Architecture

## Problem Statement

I run a pipeline that extracts CVE data from the NVD API, transforms it, stores it
in JSON stores, and builds a DuckDB data warehouse (a single-fact star plus marts)
on top. The warehouse layer is good — declarative SQL, atomic single-transaction
rebuilds, deterministic md5 keys, idempotent, no API calls at load time. But the
layers underneath it have hit real limits:

- **There is no immutable raw tier.** The fetch layer transforms each NVD page the
  moment it arrives and discards the original payload. Once a record is in the JSON
  stores I can never reproduce the exact raw input it came from, and I can never
  re-derive a field I chose not to keep. The clearest casualty is the raw CPE
  `criteria` string: it is dropped during normalization and is unrecoverable from
  the stores, which forces a full CVE re-fetch every time I want to complete the CPE
  dictionary title harvest.

- **The stores are monolithic JSON that must be rewritten in full on every batch.**
  `cpe_store.json` is ~1.1 GB, `cve_store.json` ~645 MB, `cvss_store.json` ~321 MB.
  Every save rewrites all of them regardless of how few rows changed, and each batch
  re-loads them entirely first. This is the real scaling wall — cost scales with
  total store size, not with what changed — and the multi-file save is not even
  atomic across files, so a crash mid-save can leave the stores mutually
  inconsistent.

- **State and history are ad-hoc and hard to observe.** Progress lives in a loose
  `last_run.txt` high-water mark plus a `fetch_state.json` page cursor. I cannot
  easily answer "when did the last backfill run", "what is my dictionary coverage
  over time", or "which window failed and why".

- **A perishable opportunity is open right now.** NVD has just performed a mass
  modification of its catalog. That means the *modified* feed currently re-emits a
  near-complete copy of the entire catalog within a small recent time window. This
  is normally a pathology; right now it is the one cheap moment to capture raw
  payloads (with `criteria`) for essentially the whole history in a single bounded
  sweep, instead of an expensive ~25-year published-feed crawl. The window closes
  once the mass modification settles.

Because the bronze landing sweep is large (hundreds of thousands of records over a
rate-limited, 503-prone API), it must be robustly resumable and fault-tolerant: an
interruption must never lose landed data or force a restart from zero.

This is also my capstone project, so the migration must preserve the principles the
warehouse already embodies and make them the organizing idea of the whole pipeline.

## Solution

Migrate the pipeline to a three-tier medallion architecture, applying the
warehouse's existing design philosophy (declarative, idempotent, deterministic-keyed,
DuckDB-native, atomically rebuilt) uniformly across all tiers:

- **Bronze — immutable raw landing.** Every NVD API page is persisted verbatim as
  compressed NDJSON, partitioned on disk, append-only, never mutated. Bronze is the
  replay log and audit trail: silver can always be rebuilt from bronze with zero API
  calls, and the raw `criteria` strings live here forever.

- **Silver — partitioned Parquet, the typed system of record.** Bronze is
  transformed into typed, deduplicated Parquet datasets (cve, cpe_match including
  `criteria`, cvss, reference, cwe, cpe_dictionary), partitioned by month. Writes are
  bounded to the affected partitions instead of rewriting gigabytes. Parquet keeps
  the "files on disk, DuckDB reads them natively" property the current stores have.

- **Gold — the existing DuckDB star + marts, essentially unchanged.** The schema and
  marts SQL keep their structure; the only substantive change is reading silver
  Parquet instead of the JSON stores (a near 1:1 `read_json_auto` → `read_parquet`
  swap), still built inside a single transaction, still idempotent, still no API
  calls.

The migration seizes the mass-modification window: a backward-dated, raw-only
modified-feed sweep lands near-complete historical bronze cheaply now, and any CVEs
the sweep does not touch are filled into silver from the existing JSON stores. The
bronze sweep is built for resumability and retry first: chunked windows, durable
per-batch cursors, atomic writes, generous backoff, and a circuit breaker, so a
network failure pauses and resumes rather than restarting or losing data. A runs
ledger records the state and outcome of every stage.

Cutover follows the strangler pattern: the new tier is built alongside the live
warehouse, validated by reproducing the known record counts, and only then promoted;
the legacy JSON stores are archived (kept, not deleted) before eventual retirement.

## User Stories

1. As the pipeline maintainer, I want every NVD page persisted verbatim before any
   transformation, so that I have an immutable raw record I can always replay from.
2. As the pipeline maintainer, I want the raw CPE `criteria` strings preserved in
   bronze, so that I never again need a full CVE re-fetch just to complete the CPE
   dictionary title harvest.
3. As the pipeline maintainer, I want to rebuild silver entirely from bronze with no
   API calls, so that a transform bug or schema change is fixed by reprocessing local
   data rather than re-hitting NVD.
4. As the pipeline maintainer, I want to bootstrap bronze for near-complete history
   by exploiting the current NVD mass-modification window, so that I capture raw
   payloads (with criteria) cheaply before that window closes.
5. As the pipeline maintainer, I want the backward-dated bronze sweep to fetch only
   raw pages and write them straight to bronze (bypassing the heavy JSON-store merge),
   so that the sweep is fast, memory-flat, and free of the 2 GB-per-batch rewrite.
6. As the pipeline operator, I want the bronze sweep to resume from exactly where it
   stopped after any interruption, so that an outage never forces a restart from page
   zero.
7. As the pipeline operator, I want the sweep to advance its durable cursor only
   after each batch of raw pages is safely written, so that a crash never skips or
   loses landed data.
8. As the pipeline operator, I want transient NVD failures (429, 5xx, connection
   resets, timeouts) retried with capped exponential backoff, jitter, and respect for
   `Retry-After`, so that the sweep rides through NVD's frequent flakiness without
   manual intervention.
9. As the pipeline operator, I want the sweep to split its window into chunks no
   larger than NVD's 120-day cap, so that large historical windows are never rejected
   outright.
10. As the pipeline operator, I want a circuit breaker that stops the sweep cleanly
    when NVD is persistently down, preserving all progress, so that I am not hammering
    a dead service and can resume later.
11. As the pipeline operator, I want bronze writes to be atomic (write-temp-then-
    rename), so that an interrupted write never leaves a torn or half-written raw
    file.
12. As the pipeline maintainer, I want bronze partitioned on disk by feed and date,
    so that I can find, inspect, and prune raw payloads without scanning everything.
13. As the pipeline maintainer, I want re-landing an overlapping page to be harmless
    (idempotent), so that resuming after a partial batch cannot corrupt bronze or
    create duplicates downstream.
14. As the pipeline maintainer, I want a pure bronze→silver transform that maps raw
    payloads into typed rows (including `criteria` and the normalized identity
    fields), so that the transformation logic is deterministic and testable in
    isolation.
15. As the pipeline maintainer, I want silver written as month-partitioned Parquet,
    so that updates rewrite only the affected partition rather than the whole store.
16. As the pipeline maintainer, I want silver upserts to deduplicate by natural key
    and keep the newer `last_modified`, so that re-processing the same CVE replaces
    rather than duplicates it — mirroring today's store semantics.
17. As the pipeline maintainer, I want any CVEs not covered by the mass-mod sweep
    filled into silver from the existing JSON stores, so that silver coverage is
    complete even though those few rows lack `criteria` initially.
18. As a downstream analyst, I want the gold star and marts to be unchanged in shape,
    so that my existing queries keep working after the migration.
19. As the pipeline maintainer, I want gold to read silver Parquet via a near 1:1
    swap of the existing SQL, so that the warehouse's declarative, single-transaction,
    idempotent build is preserved.
20. As the pipeline maintainer, I want the migrated warehouse validated by
    reproducing the known record counts before cutover, so that I can prove
    equivalence rather than hope for it.
21. As the pipeline maintainer, I want the new tier built alongside the live
    warehouse (strangler pattern), so that I always have a working warehouse during
    the migration.
22. As the pipeline maintainer, I want the legacy JSON stores archived (not deleted)
    after a successful cutover, so that I have a fallback during the grace period.
23. As the pipeline maintainer, I want a runs ledger recording each stage's window,
    pages, rows in/out, status, error, and timing, so that pipeline state and history
    are queryable instead of scattered across loose files.
24. As the pipeline maintainer, I want to query the ledger for "when did the last
    sweep/backfill run" and "dictionary coverage over time", so that I can observe the
    pipeline's health and progress.
25. As the pipeline maintainer, I want a failed run recorded in the ledger with enough
    context to resume, so that recovery is informed and the cursor and history agree.
26. As the pipeline maintainer, I want malformed records quarantined at the
    bronze→silver boundary rather than failing the whole batch, so that one bad record
    never blocks an otherwise good batch from landing.
27. As the capstone evaluator, I want to see lineage demonstrated live — delete
    silver, rebuild it from bronze; rebuild gold from silver — so that reproducibility
    is provable end to end with no network.
28. As the pipeline maintainer, I want the steady-state pipeline (post-migration) to
    land bronze, derive silver, and rebuild gold on its normal incremental schedule,
    so that the medallion flow is the permanent operating mode, not a one-off.
29. As the pipeline maintainer, I want the CPE dictionary title harvest to be driven
    off silver's `criteria` column with no CVE re-fetch, so that completing the
    dictionary becomes a cheap, incremental, resumable job.
30. As the pipeline maintainer, I want documented lineage roots (bronze begins at the
    migration; pre-migration history roots at the bronze captured from the mass-mod
    sweep), so that the provenance story is honest and defensible.
31. As the pipeline operator, I want the sweep to stream pages to disk rather than
    materialize the whole window in memory, so that landing the full catalog does not
    exhaust memory.
32. As the pipeline maintainer, I want the fetch layer split so it yields raw
    envelopes and the transform becomes a separate pure stage, so that bronze landing
    and silver transformation are cleanly decoupled and independently testable.

## Implementation Decisions

**Tiers and formats**
- Three tiers: **bronze** (immutable raw, compressed NDJSON), **silver** (typed,
  deduplicated, month-partitioned Parquet), **gold** (DuckDB star + marts).
- Silver format is **partitioned Parquet files** (decided), to preserve the existing
  "DuckDB reads the stores natively / tool-agnostic files on disk" principle and to
  keep the gold SQL change to a near 1:1 `read_json_auto` → `read_parquet` swap.
- Bronze is partitioned by feed (published / modified) and date; silver is
  partitioned by month (published month for the time-series axis).

**Bronze bootstrap strategy (decided)**
- Seize the NVD mass-modification window: run a backward-dated, raw-only **modified-
  feed** sweep now, with `since` set just before the mass-modification timestamp, to
  land near-complete historical bronze (including `criteria`) in one bounded sweep.
- Fill any CVEs not touched by that sweep into silver from the existing JSON stores
  (those rows lack `criteria` initially and are completed later by ordinary harvest).
- The bronze sweep deliberately bypasses the JSON-store merge path: it only fetches
  raw pages and writes them to bronze, then advances its cursor.

**Module — raw fetch (modify)**
- Split transformation out of the page iterator. The fetch layer yields raw NVD
  vulnerability envelopes per page as `(raw_entries, next_index, total)`, with the
  end bound pinned across resumes so `startIndex` paging stays stable. The existing
  per-request retry (capped exponential backoff with jitter, `Retry-After`, retry on
  429/5xx and network resets, bounded attempts) is reused unchanged.

**Module — bronze landing sink (build, deep module)**
- Simple interface: given a feed, a time window, and a durable cursor, fetch raw
  pages and append them verbatim to partitioned compressed NDJSON, advancing and
  persisting the cursor only after each batch is durably written.
- Encapsulates: window chunking (≤120 days), pagination, atomic writes (temp +
  rename), compression, partition layout, cursor persistence, streaming-to-disk
  (no whole-window materialization), and the circuit breaker for persistent NVD
  outages. Re-landing overlapping pages is idempotent.

**Module — resumable sweep controller (build / extend existing fetch-state)**
- Drives the chunked windows, owns the durable cursor (superseding the standalone
  `last_run.txt` + `fetch_state.json` once the ledger is in place), resumes mid-feed
  after interruption, and records progress to the runs ledger.

**Module — bronze→silver transform (build, deep pure module)**
- Pure functions mapping a raw payload into typed silver record sets: cve, cpe_match
  (including the preserved raw `criteria` plus the normalized identity fields and
  version windows), cvss (one per version × scorer), reference (url/source/tags), and
  cwe (id/type). Deterministic and side-effect-free.

**Module — silver writer (build)**
- Writes/merges a batch of silver rows into the correct month partition, rewriting
  only affected partitions. Upsert semantics deduplicate by natural key and retain the
  newer `last_modified`, mirroring the current store's replace-if-newer behavior. May
  use DuckDB to perform the merge and emit Parquet.

**Module — runs ledger (build, observability)**
- Append-only record per stage run: run id, stage, feed, window, pages, rows in,
  rows written, status, error, started/ended timestamps. Queryable (a DuckDB/SQLite
  table) to answer freshness, coverage, and failure questions.

**Module — gold builder (modify, minimal)**
- The existing two-layer build (star + marts in one transaction, idempotent, no API
  calls) is preserved; reads switch from the JSON stores to silver Parquet. Naming
  convention (`*_fact` / `*_dim` / `*_bridge` / `*_mart`), deterministic md5 keys,
  conformed gap-free date dimension, bridge-carried relationship attributes, headline
  CVSS rule, and single-fact modeling are all unchanged.

**Module — migration & validation harness (build)**
- Builds the new tier alongside the live warehouse, then asserts the migrated star's
  record counts reproduce the established totals (the CVE / CPE / CVSS counts recorded
  in the pipeline checkpoint) and spot-checks key parity against the legacy warehouse,
  gating cutover on a clean match.

**Cutover (decided)**
- Strangler pattern: live warehouse stays authoritative until validation passes; on
  success, promote the new tier and archive the JSON stores; retire them after a grace
  period.

**Data-quality gate**
- Schema validation moves to the bronze→silver boundary; malformed records are
  quarantined (a rejects dataset) rather than failing the batch.

## Testing Decisions

**What makes a good test here:** tests assert externally observable behavior, not
internal structure. They pin down *what* a module guarantees (a sweep resumes without
loss; a transform produces the right typed rows; gold reproduces the known counts; a
run is recorded), not *how* it is implemented, so refactors do not break them.
Network and clock are controlled via mocking/injection; no test calls the real NVD
API or depends on wall-clock timing.

**Modules to be tested (all four selected):**

1. **Bronze landing — retry and resumability.** With mocked HTTP: an interrupted
   sweep resumes from its persisted cursor and lands the remaining pages; a batch is
   not marked done until its raw pages are durably written; storms of 429/503/
   connection-reset responses are retried and eventually land; re-landing an
   overlapping page is idempotent; the raw envelope is preserved byte-for-byte (no
   transformation leakage into bronze); the circuit breaker stops cleanly on
   persistent failure while preserving progress. Prior art: the existing mocked-HTTP
   retry/backoff tests.

2. **Bronze→silver transform.** As pure-function tests over representative raw
   payloads: `criteria` is preserved alongside the normalized identity fields; version
   windows and the vulnerable flag map correctly; multi-version/multi-scorer CVSS
   expands to the expected rows; references and CWEs explode correctly; deduplication
   by natural key behaves as specified. Prior art: the existing extractor/normalizer
   unit tests.

3. **Silver→gold equivalence.** Building gold from a fixed silver fixture in an
   in-memory DuckDB reproduces the same star/marts shape as today, the row counts
   match the established checkpoint totals, and md5 key parity holds between the legacy
   and migrated builds. Prior art: the existing in-memory-DuckDB warehouse load tests.

4. **Runs ledger / observability.** Each stage run writes exactly one ledger record
   with the correct window/pages/rows/status; a failed run is recorded with resumable
   context; coverage/freshness queries return the expected values over a seeded
   ledger. Prior art: the in-memory store/double tests for deterministic, network-free
   assertions.

## Out of Scope

- A full ~25-year **published-feed** crawl for historical bronze. The mass-mod
  modified-feed sweep plus the legacy-store union is the chosen bootstrap; an
  authoritative published-feed backfill is a possible future, non-blocking job.
- Completing the entire CPE dictionary **title harvest**. The migration makes it cheap
  (driven off silver `criteria`, no re-fetch), but running it to full coverage is a
  separate ongoing backfill, not part of this migration.
- Reconstructing historical **bronze older than what the mass-mod sweep captures**.
  Bronze lineage roots at the migration; this is documented, not back-filled here.
- Changes to the **warehouse dimensional model** (the star/marts design, headline CVSS
  rule, naming, key strategy) — preserved as-is.
- Multi-writer/ACID table formats (Iceberg/Delta), external orchestration (Airflow),
  and any move off a single node — noted as future doors, not built now.
- Ingesting the **MITRE CWE catalog** (cwe_dim stays identity-only) and any move to
  full SCD/revision history (current-state + set-once `first_ingested` is retained).

## Further Notes

- **Perishability.** The bronze bootstrap depends on NVD's current mass-modification
  state; the modified feed only re-emits the near-complete catalog while that window
  is open. The raw-landing sweep should be prioritized ahead of building the silver
  and gold transforms, because bronze is durable once on disk whereas the cheap
  capture window is not.
- **Why the mass-mod sweep works.** NVD caps a single query on the *time* window
  (120 days), not record count; pagination handles count. A small recent window set
  just before the mass-modification therefore returns the whole re-stamped catalog,
  paged, in a couple of hours of rate-limited fetching.
- **Lineage story (capstone).** "Bronze begins at migration; pre-migration history
  roots at the bronze captured during the mass-mod sweep." Reproducibility is
  demonstrable: silver rebuilds from bronze, gold rebuilds from silver, both with no
  network.
- **Reliability gain.** Today's multi-file JSON save is not atomic across files; the
  silver Parquet partition writes (and the single-transaction gold build) close that
  gap.
- **Validation oracle.** The pipeline checkpoint's recorded CVE / CPE / CVSS totals
  are the equivalence gate the migrated warehouse must reproduce before cutover.
