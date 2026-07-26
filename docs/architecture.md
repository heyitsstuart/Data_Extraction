# Architecture & design decisions

This document explains **what the pipeline is, how it is shaped, and — most importantly —
why** each major decision was made. It is the "reasoning" companion to the reference
material in [`../CONTEXT.md`](../CONTEXT.md) (exhaustive module map, schemas, env vars) and
[`lineage.md`](lineage.md) (the migration and data-lineage story).

If you are running the app for the first time, start with [`setup.md`](setup.md). If a run
has failed and you need to recover, go to [`operations.md`](operations.md).

---

## 1. What the system does

It incrementally ingests CVE (Common Vulnerabilities and Exposures) data from the **NVD API
v2**, lands it through a **medallion architecture** (bronze → silver → gold), and serves a
**DuckDB star-schema warehouse** for analytical / research SQL. Each cycle fetches only what
was published or modified since the last run, so the data set grows incrementally rather
than being rebuilt from NVD every time.

```
NVD API v2 ──▶ BRONZE ──▶ SILVER ──▶ GOLD ──▶ analysts / research SQL
            (raw NDJSON) (typed     (DuckDB star
                          Parquet)   + marts)
```

The current (post-migration) operating mode is one command — `python -m src.pipeline` —
which runs the whole medallion flow end to end. See [`operations.md`](operations.md) for the
full command surface.

---

## Diagrams

Two rendered references (regenerate with `python docs/generate_diagrams.py`; PNG copies
sit beside the SVGs for tooling that can't display SVG).

**Pipeline flow** — the medallion tiers, the daily reference-enrichment feeds that fold
into silver, and the orchestration contract:

![CVE pipeline flow: NVD API to bronze, silver and gold, with KEV/EPSS/CWE/CPE enrichment feeds](pipeline_flow.svg)

**Warehouse ERD** — the gold star schema: the central `cve_fact`, its role-playing
`date_dim`, the CPE/CWE/CVSS/KEV dimensions, and the many-to-many bridges:

![CVE warehouse star-schema ERD: cve_fact surrounded by dimensions and bridges](warehouse_erd.svg)

---

## 2. The big decision: medallion architecture over the legacy JSON stores

**Decision.** Replace the original "fetch → transform → three big JSON stores → rebuild
warehouse" pipeline with a layered **bronze / silver / gold** medallion, and migrate to it
with a [strangler-fig cutover](lineage.md) rather than a flag-day rewrite.

**Context — what the legacy design was.** The original pipeline fetched CVEs and wrote three
monolithic JSON arrays (`cve_store.json`, `cpe_store.json`, `cvss_store.json`, each hundreds
of MB), then a separate load step rebuilt a DuckDB warehouse from them. That path still
exists as `python -m src.pipeline.run_pipeline` but is **retired** (the production stores
were archived on cutover — issue 008).

**Why it was changed.**

- **No immutable source of truth.** The transform ran *during* ingest, so the only record of
  what NVD returned was the already-transformed JSON. If a transform bug shipped, the raw
  data to reprocess from was gone — you had to re-fetch from NVD (slow, rate-limited, and the
  remote data has since changed).
- **Reprocessing meant re-fetching.** Any schema change or backfill required hitting the NVD
  API again over a huge window. The CPE-dictionary backfill literally re-fetched the entire
  CVE window just to recover the raw `criteria` strings it had thrown away.
- **Coupled, all-or-nothing writes.** A single atomic save covered all three multi-hundred-MB
  stores. This was correct but coarse: a small incremental window still loaded and rewrote
  the whole store.
- **Operational opacity.** State lived in loose files (`last_run.txt`, `fetch_state.json`,
  `checkpoint.json`). "When did the last run actually land data?" / "how has coverage grown?"
  could not be answered without grepping disk.

**What the medallion buys us.**

| Tier | What it is | Key property |
|------|-----------|--------------|
| **Bronze** | Raw NVD envelopes landed verbatim, compressed NDJSON, partitioned `feed=/date=` | **Immutable replay log.** Never transformed, never mutated. Everything below is rebuildable from it with **zero API calls.** |
| **Silver** | Typed, deduplicated, month-partitioned Parquet | Rebuildable from bronze offline. Bounded per-partition upserts (replace-if-newer by `cve_id`). |
| **Gold** | DuckDB star + marts (`data/warehouse.duckdb`) | Rebuildable from silver offline. Full, single-transaction idempotent rebuild. |

The decisive win is **separation of capture from interpretation**: bronze captures truth
once; silver and gold are pure, offline, re-runnable derivations. A transform bug is now a
local replay (`python -m src.silver.from_bronze`), not an NVD re-fetch.

**Why a strangler cutover (not a rewrite).** The live warehouse stayed authoritative the
entire time. The new tier was built *alongside* it and only promoted after two independent
validation gates passed (count parity vs. the pipeline checkpoint, and md5-key parity vs. the
legacy warehouse). The legacy JSON stores were **archived, not deleted**, so a rollback path
exists through the grace period. Full procedure in [`lineage.md`](lineage.md).

---

## 3. Bronze: an immutable, append-only replay log

**Decision.** Land raw NVD pages verbatim as gzipped NDJSON under
`data/bronze/feed=<feed>/date=<YYYY-MM-DD>/*.ndjson.gz`, append-only, never updated.

**Why.**
- **Replayability.** Because the raw envelope is preserved (including the raw CPE `criteria`
  strings that silver later normalizes away), any downstream tier can be rebuilt without the
  network. This is the property the legacy design lacked.
- **Partition-by-date** makes the steady-state silver build *bounded*: a cycle only re-reads
  the `date=` partitions its window touched (`build_silver_from_bronze(since=...)`), not the
  whole catalog.
- **Append-only** means concurrent re-landing of overlapping pages is harmless — it just adds
  part files; dedup happens in silver. No locking, no read-modify-write on bronze.

**History root.** Bronze begins at the migration — specifically the **mass-modification
bootstrap sweep** (issue 004), captured while NVD's `modified` feed re-emitted the near-whole
catalog. There is no bronze older than that; reconstructing earlier raw history is
out of scope (CVEs the sweep missed were folded into silver from the legacy stores instead —
see [`lineage.md`](lineage.md)).

---

## 4. Silver: typed Parquet with idempotent, replace-if-newer upserts

**Decision.** Derive silver from bronze via the **pure** `transform_batch` (the same
transform the live ingest uses), write month-partitioned Parquet, and **upsert
replace-if-newer keyed by `cve_id`**. Malformed payloads are quarantined to a `_rejects`
dataset rather than failing the batch.

**Why.**
- **Idempotency is the safety net for the whole pipeline.** Because silver replaces a row only
  when the incoming record is strictly newer, re-running an overlapping window — or moving
  `last_run` backward to backfill — can never downgrade a newer row with stale data. This is
  what makes "just re-run it" a safe recovery story (see [`operations.md`](operations.md)).
- **Pure transform = offline rebuildable + unit-testable.** Nothing in the silver path imports
  an HTTP client; it reads local files and calls pure functions, so the full bronze→silver
  rebuild is network-free *by construction*.
- **Quarantine over crash.** One malformed envelope shouldn't sink a 200-record batch; it goes
  to `_rejects` and the rest proceeds.
- **Bounded memory.** The rebuild flushes to disk every N part files instead of materializing
  the whole catalog; because the upsert is idempotent, chunked flushes converge to the same
  silver as a single write.

### Bulk-snapshot writes: JSON load, not row-by-row (July 2026 perf fix)

**Decision.** The full-snapshot reference writers (`write_epss`, `write_cpe_dictionary`)
stage their rows into DuckDB as **JSON** ingested by its vectorized reader — via the shared
helper `src/silver/bulk_insert.py::bulk_insert(con, table, schema, rows)` — rather than
looping `con.executemany("INSERT … VALUES …")`. The JSON is handed over as a *bound
parameter*, not a temp file; see the temp-file retirement below.

**Why (the bug this fixed).** These catalogs are large — EPSS is a score for *every* CVE
(~345k rows), and the CPE dictionary serving catalog is ~277k rows rewritten in full on
every resolve. DuckDB's `executemany` issues **one INSERT statement per row** (~33 rows/s
measured), so `write_epss` took **~3.2 hours** and every dictionary resolve took hours —
the "second offline part" of a refresh that looked like a hang. `read_json` ingests the
same data at ~15k rows/s: EPSS refresh end-to-end went from **~3.2 h to ~33 s**.

**Why JSON and not CSV.** The fast alternatives were benchmarked. A DataFrame/Arrow
register is unavailable (no pandas/pyarrow installed); multi-row `INSERT … VALUES` (bound
or literal) is still slow (DuckDB re-parses a huge statement, ~1.3k rows/s); CSV `COPY` is
fast **but** has no way to distinguish `NULL` from an empty string without a marker like
`nullstr ''` — which conflates "no title" with "empty title" and violates the pipeline's
**null-not-sentinel** rule (§5, `cve_fact`). JSON carries `null` natively and distinct
from `""`, so a Python `None` round-trips to true SQL `NULL` with no sentinel, and titles
containing commas/quotes/newlines need no escaping. `write_epss` additionally filters to
known CVEs with a SQL semi-join against the `cve` partitions rather than pulling ~345k ids
into a Python set.

### The temp NDJSON file is retired: rows travel as a bound payload (July 2026)

**Decision.** The bulk JSON load stays; the **temporary file** it used to go through is gone.
`src/silver/json_bind.py` serialises a batch to one JSON array and passes it as a single
*bound parameter*, which DuckDB expands via `from_json` over the explicit per-column
structure. Both NDJSON writers use it: `bulk_insert` (chunked at `CHUNK_ROWS`, so a 278k-row
dictionary never has to be held whole) and the silver partition writer, whose only output
file is now the Parquet itself.

**Why (the bug this fixed).** A temp NDJSON file is pipeline data sitting on disk in a format
on-access virus scanners inspect **as script**. On 2026-07-26 Windows Defender matched its
JavaScript-obfuscation heuristic (`VirTool:JS/Anomelesz.A`) against
`data/silver/cve/month=2026-06/.tmp-*.ndjson` and quarantined it *between* the write and
DuckDB's open, failing the run with `IOException: … the file contains a virus or potentially
unwanted software`. It was a false positive: 25 of that partition's 8,001 CVE descriptions
quote an XSS proof-of-concept, which is exactly what the heuristic looks for. The partition
Parquet survived intact — the temp-sibling + `os.replace` contract held — but the stage died.

**Why not a path exclusion.** An exclusion fixes one machine. The pipeline is run on more
than one, and the failure is *content*-triggered: any month whose CVE text happens to quote a
payload can trip it, on any host with any on-access scanner. Writing no intermediate removes
the class of failure rather than suppressing one instance of it.

**Cost.** Measured ~19k rows/s versus ~23k for the temp-file path at dictionary scale (278k
rows: 14.7 s vs 11.8 s) and 0.36 s for a real 8,001-row month partition — same order, still
orders of magnitude above `executemany`'s ~33 rows/s, and output is byte-identical. Peak
memory is one chunk's payload, so the bounded-memory property above is preserved.

**Also fixed.** `_write_partition` leaked its temp Parquet whenever the write raised (the
`finally` only removed the NDJSON), so the quarantined run left a zero-byte `.tmp-*.parquet`
orphan in the partition directory. Cleanup now covers the Parquet too, and tolerates an
already-absent file so a cleanup error can never mask the error that actually broke the run.

---

## 5. Gold: a SQL-first, single-transaction, idempotent star rebuild

**Decision.** Build the warehouse declaratively from SQL (`schema_silver.sql` + `marts.sql`),
reading silver Parquet via DuckDB's native `read_parquet`, with every object a
`CREATE OR REPLACE … AS SELECT`. The star and marts build in **one transaction**, as a
**full rebuild** each run.

**Why.**
- **Full rebuild beats incremental maintenance here.** Silver already holds the deduped current
  state, so ~20K rows rebuild in well under a second (and this scales toward full-NVD before
  rebuild time matters). A full rebuild has no drift, no incremental-merge bugs, and no
  partial-update states — the warehouse is always a clean function of silver.
- **Single transaction = crash-safe.** A mid-load failure rolls back to the prior good
  warehouse; there is never a half-built warehouse on disk.
- **SQL-first** keeps the dimensional logic where it's most legible and lets DuckDB read the
  Parquet/JSON directly with no intermediate ORM layer.

### Dimensional modeling decisions

The gold layer is a **single-fact star** (`cve_fact`) plus dimensions, bridges, and a thin
**marts** layer. The non-obvious choices and their rationale:

- **`cve_fact` has exactly one row per CVE — always**, including the ~58% with no CPE and
  ~14% with no CVSS. It is derived from the authoritative entity list (the CVE store/silver),
  with CVSS folded in by `LEFT JOIN`. *Why:* a fact table that drops entities without a
  child can't answer "how many CVEs have no score?" — the most basic coverage question.
- **Missing data is `NULL`, never a sentinel** (no `"NULL"` strings, no `-1`). *Why:*
  aggregates over `base_score` (`AVG`, percentiles) ignore NULLs automatically, and
  `COUNT(base_score)` vs `COUNT(*)` gives scored-coverage for free. Labeling
  (`COALESCE(base_severity,'UNKNOWN')`) is a query-time concern, not a storage concern.
- **`date_dim` is one row per calendar day, gap-free**, not one per CVE. Published,
  last-modified, and first-ingested are a **role-playing** dimension (three FKs into the same
  `date_dim`). *Why:* gap-free dates make time-series ("CVEs per month") correct even for
  months with zero CVEs, and role-playing avoids three near-identical date tables.
- **Version windows live on `cve_cpe_bridge`, not `cpe_dim`.** A product is one `cpe_dim` row
  but many bridge rows, each carrying its own affected `version_start/end_including/excluding`
  + `is_vulnerable`. *Why:* the same product appears across many CVEs with different affected
  ranges — putting the range on the dimension would explode it and break dedup.
- **Surrogate keys only where the natural key is dirty.** `cwe_id` and `date_key` are natural;
  `cpe_dim` uses a deterministic **md5 of its 8 identity fields**, recomputed identically in
  the bridge so no join-back is needed. *Why:* md5 gives a stable, content-derived key that
  the silver build and the legacy build hash *identically* — which is exactly what the
  migration's key-parity gate verified.
- **No FK constraints or manual indexes.** *Why:* a columnar engine on a clean, fully-derived
  star makes them redundant; the derivation guarantees referential integrity by construction.
- **Marts are thin projections, one per analytical goal**, rebuilt in the same transaction
  (`cvss_methodology_mart`, `severity_trends_mart`, `exploitability_mart`, `vendor_risk_mart`).
  *Why:* keep the star as the single source of truth and push question-shaped denormalization
  into cheap, disposable views rather than into the fact table.

### Headline-CVSS rule (one decision, mirrored in two places)

A single "headline" score is folded onto `cve_fact`: the **Primary** scorer, preferring the
newest version (v4.0 → v3.1 → v3.0 → v2.0), or `NULL` when no Primary exists (no Secondary
fallback). The same rule is implemented **twice** — as the pure Python `select_headline_cvss`
and in SQL in the schema build — so the Python ingest and the SQL warehouse agree. The full
multi-version × scorer detail is preserved separately on `cve_cvss_bridge`; the headline is
only a convenience denormalization.

---

## 6. The CPE dictionary: local mirror, referenced-only serving, off the critical path

The CPE-title enrichment went through two designs; both generations and the failure that
forced the second are recorded here because the constraints still hold.

**Decision A — the *serving catalog* holds only *referenced* CPE names.** The silver
dictionary Parquet that gold joins carries titles/deprecation for just the criteria that
actually appear on ingested CVEs.

*Why:* it keeps the gold join proportional to the data, and the warehouse `LEFT JOIN`s
titles in pure SQL — an unresolved product simply shows `NULL` title, never a failure.
This is also why **dictionary coverage never gates anything**: not the cycle, not
migration validation (which checks count and md5-key parity only).

**Decision B — keep dictionary work off the ingest critical path.** All dictionary jobs
are **separate, resumable jobs**, never steps of `python -m src.pipeline`.

*Why this matters (a real failure we designed around):* when NVD mass-modifies its
catalog, a tiny date window suddenly returns ~every CVE. With title lookups inline, the
cursor / `last_run` advance was gated behind *thousands* of slow per-name CPE lookups — a
single cycle could take hours and stall the high-water mark. Off-path, a cycle does only
sweep → silver → gold and advances promptly; titles fill in on their own schedule and only
ever enrich (never block) the warehouse.

**Decision C — fetch by bulk mirror, not per-name lookups** (July 2026 revision). The
first-generation harvest (`harvest_dictionary`, retained for small top-ups) asked NVD one
`cpeMatchString` question per criteria. *That approach cannot finish*: at ~50 req/30s and
~370k referenced criteria, it needs days of continuous NVD uptime, and NVD's chronic 503
storms guarantee it never gets them — a week of day-long runs had covered 8.7% of the
backlog. The replacement (`python -m src.silver.bulk_dictionary`) downloads the **entire**
dictionary (~1.8M entries ≈ 180 max-size pages, one evening even through outages) into a
local mirror (`silver/cpe_dictionary_full/`, per-page Parquets, resume cursor derived from
the files on disk), then **resolves criteria locally** with cpeMatchString-like wildcard
matching — zero API calls for the entire backlog. The counterintuitive lesson: fetching
*everything* is ~2,000× fewer requests than fetching only what you need one name at a
time. Decision A still holds — the full mirror is a *fetch* optimization; the serving
catalog stays referenced-only.

**Decision D — keep the mirror fresh incrementally, never by re-download.**
`python -m src.silver.refresh_dictionary` fetches only entries NVD modified since the
last refresh (`lastModStartDate` window, auto-chunked to NVD's 120-day cap — typically a
page or two), lands them as `updates-*.parquet` that override the bulk pages per
`cpe_name`, and **re-resolves the criteria whose products changed** (the "stale keys"),
so retitles and deprecation flips propagate instead of the catalog being write-once.
NVD never deletes dictionary entries (deprecation *is* a modification), so an
arbitrarily old mirror always catches up incrementally; re-downloading is disaster
recovery only. The refresh window stamp (`refresh_state.json`) advances only after a
fully successful land + re-resolve, so failed runs re-cover their window (idempotent
upsert — the newest file wins per name).

*The re-resolve is scoped to the touched buckets, not the whole backlog.* An incremental
refresh only changes entries in a handful of `(vendor, product)` buckets, so
`resolve_criteria(stale_keys=…)` (a) indexes **only** those buckets —
`load_full_index(only_keys=…)` pushes the filter into SQL via `split_part`, ~50 s / 150k
buckets → ~7 s / a handful — and (b) narrows the resolve candidates to criteria in those
buckets. Without this, every refresh re-attempted all ~90k criteria that match nothing in
the dictionary (they are never stored, so they were retried forever) and reloaded the whole
~1.8M-entry mirror into a ~300 MB Python dict. The full backlog sweep still happens, but
only in the one-time `bulk_dictionary` resolve (`stale_keys=None`). During a refresh the
index-load log reads `cpe dictionary: indexed … (touched-bucket scope)` — earlier it said
`bulk dictionary: indexed 1.8M …`, which misleadingly implied a re-download.

The legacy per-name harvest remains hardened for its top-up role: ~8 retries per lookup
ride through a *misfiring* server, while a **run-spanning failure-rate circuit breaker**
(`HarvestBreaker`) stops the run fast when NVD is genuinely *down*. On a trip it persists
everything harvested so far, records a `failed` ledger row, and exits 2 (resumable).
See [`operations.md`](operations.md) for the runbook.

---

## 7. Resilience: resumable, fault-tolerant, network-aware by design

NVD's `modified` feed can be hundreds of thousands of records and the service throws frequent
transient 503s / read-timeouts, so **every stage that touches the network is built to be
interrupted and resumed without losing or double-counting data.**

- **Request-level retry/backoff.** `_request_with_retry` retries transient 503/5xx/429 and
  network errors up to `NVD_MAX_ATTEMPTS` (default 8) with capped exponential backoff
  (`NVD_BACKOFF_CAP`, default 60s) and a `NVD_TIMEOUT`-second read timeout, honoring
  `Retry-After`.
- **Resumable sweeps with a pinned window.** The bronze sweep records a durable per-feed
  cursor and pins its `window_end` once per campaign, so paging stays stable across resumes.
  An interrupted sweep resumes its pinned window and ignores a freshly-derived start until the
  campaign completes.
- **Circuit breaker for "down vs. flaky."** Retries handle a *flaky* server; a sliding-window
  failure-rate breaker handles a *down* server by stopping cleanly instead of grinding the
  retry budget to zero on every request.
- **High-water mark advances last.** `last_run.txt` advances only **after** gold is rebuilt
  (steady state) / per completed chunk (legacy). An abort therefore resumes the same window
  rather than skipping it. The idempotent silver upsert absorbs any re-landed overlap.

The deliberate design rule throughout: **make progress durable before advancing the marker**,
and **make every re-run idempotent**, so the universal recovery action is simply "re-run it."

### One run per stage: the concurrency lock

**Decision.** Each scheduled job holds an exclusive **per-stage lock** for the duration of
its run (`src/ledger/stage_lock.py::StageLock`, wrapped around every refresh `main()` and
`bulk_dictionary`). A second run of the *same* stage — a slow run overlapping the next
scheduler tick, or a careless manual re-run — is refused: it prints who holds the lock and
exits **3** (`EXIT_LOCKED`) without doing any work.

**Why.** Idempotency makes re-running *after* a failure safe, but it does **not** make two
copies running *at once* safe: two instances of a refresh would double the NVD request rate
(429 storms) and race two writers onto the same full-snapshot Parquet (last-writer-wins,
possibly clobbering the other's resolved rows). The runs ledger only records a row *after* a
run ends, so it cannot answer "is one already running?" *while* one is in flight — this lock
fills that gap. Note this complements, and does not replace, the fact that **different**
stages remain safe to run concurrently (they write disjoint datasets — §8).

**How it is safe.** Acquisition is atomic — `os.open(..., O_CREAT | O_EXCL)` either creates
the lockfile (`data/locks/<stage>.lock`, carrying pid + host + start time) or fails because
a holder exists, with no check-then-write race. A lock left behind by a *crashed* run is not
a permanent wedge: the next run reads the holder's pid, finds the process gone (cross-platform
liveness check), treats the lock as **stale**, and reclaims it. The lock is released on
context exit — including on exception — so a normal failure frees it immediately.

---

## 8. The runs ledger: operational state as queryable history

**Decision.** Record **one row per stage run** (window, pages, rows in/out, status, error,
timing) into an append-only DuckDB table (`data/runs_ledger.duckdb`), on **both success and
failure**, instead of leaving operational state scattered across loose files.

**Why.**
- **Freshness and coverage become ordinary SQL.** "When did the last sweep land anything?"
  (`last_run(stage=...)`) and "how has coverage grown over time?" (`coverage_over_time(...)`)
  no longer require grepping disk.
- **Failed runs are recorded too**, with the window and partial progress, so they *agree with*
  the durable cursor a stage leaves behind — recovery is informed, not blind.
- **Append-only = immutable audit trail.** Rows are only ever inserted; the ledger is
  rebuildable history, kept out of version control like the warehouse.
- **It is the source of truth for "what actually ran"** — more trustworthy than `last_run.txt`
  alone, which is only a coarse high-water mark.

Stages recorded: `bronze_sweep` (per feed), `silver_from_bronze`, `gold_load`, `publish`
(the serving-snapshot export — one row per cycle-ending or standalone publish),
`dictionary_bulk_download` / `dictionary_resolve` / `dictionary_refresh`,
`dictionary_harvest` (legacy per-name), `kev_refresh` / `epss_refresh` / `cwe_refresh`
(+ the retired legacy stages). The ledger database is opened briefly by each of these
concurrent jobs; `RunsLedger` retries through DuckDB's exclusive-file-lock collisions
(bounded, ~15s) so simultaneous jobs never crash on bookkeeping. (That is about *different*
stages sharing the ledger file; preventing two runs of the **same** stage is the separate
per-stage run lock — §7.)

---

## 9. Schema validation at the boundary

Every record is validated against a JSON schema (`cve_schema.json`, `cpe_schema.json`,
`cvss_schema.json`, `cpe_dictionary_schema.json`) **before** the stores are written; a
validation failure fails the batch *before* any write, with the offending `cve_id` and reason
logged. *Why:* catch malformed data at the trust boundary (just after transform) so a bad
record can never reach a downstream tier — fail closed, loudly, and diagnosably.

---

## 10. What is in version control, and what is not

A consistent rule: **anything rebuildable from NVD or from a lower tier is kept on disk but
git-ignored.** That covers bronze, silver, the processed JSON stores, the warehouse(s), the
runs ledger, the archive, and logs (each is large and/or rebuildable). What *is* committed:
the source, the SQL, the JSON schemas, the issue/PRD history, and this documentation. *Why:*
the repo stays small and fast (committing ~1 GB of JSON froze the editor), and the
git-ignored artifacts are always one command away from being regenerated.

---

## 11. Decision log (quick reference)

| # | Decision | Primary reason |
|---|----------|----------------|
| 1 | Medallion (bronze/silver/gold) over monolithic JSON stores | Immutable raw capture → offline, idempotent reprocessing without re-fetching NVD |
| 2 | Strangler cutover, archive (not delete) legacy | Live warehouse stays authoritative; gated, reversible migration |
| 3 | Bronze append-only, date-partitioned NDJSON | Replayable truth; bounded steady-state silver builds |
| 4 | Silver replace-if-newer upsert by `cve_id` | Re-runs and backfills can never downgrade newer data (safe recovery) |
| 5 | Gold full rebuild in one transaction | No drift, crash-safe, trivially cheap at current scale |
| 6 | `cve_fact` one row per CVE incl. childless ones | Coverage questions are answerable; NULL not sentinel |
| 7 | Version windows on the bridge, md5 keys on `cpe_dim` | Preserve dedup; content-derived keys hash identically across builds |
| 8 | CPE dictionary: bulk local mirror + local resolve, off-path | Per-name harvest can't finish under NVD rate limits/outages; mass-modify events can't stall ingest; enrichment never blocks |
| 8b | Dictionary freshness via `lastModified` refresh + stale re-resolve | No re-downloads ever; retitles/deprecations propagate (catalog not write-once) |
| 8c | Refresh re-resolve scoped to touched `(vendor,product)` buckets | Stop reloading the 1.8M-entry mirror and re-attempting ~90k never-matching criteria every run |
| 9 | Retry + circuit-breaker + cursor on every network stage | Survive NVD's flakiness/outages without losing or double-counting |
| 9b | Bulk-snapshot writes via NDJSON `read_json`, not `executemany` | Row-by-row insert was ~33 rows/s → EPSS write 3.2 h; JSON preserves NULL (no sentinel), ~33 s |
| 9c | Per-stage run lock (exit 3 if already running) | Idempotency covers re-runs, not concurrent double-runs; prevent 429 storms + write races |
| 9d | Bulk JSON reaches DuckDB as a **bound payload**, never a temp file on disk | Row 9b's temp NDJSON was pipeline data on disk in a format on-access virus scanners read as *script*. Defender's JS-obfuscation heuristic quarantined `silver/cve/month=2026-06/.tmp-*.ndjson` between the write and DuckDB's open and failed the run — a false positive on the 25-of-8,001 CVE descriptions that quote an XSS proof-of-concept. A path exclusion fixes one machine, and the trigger is *content*: any month's text can trip it on any host with any scanner, so the intermediate is removed instead of the alarm suppressed. Costs ~19k vs ~23k rows/s (byte-identical output), still far above `executemany`'s ~33; chunking keeps peak memory at one payload |
| 10 | Append-only runs ledger | Operational freshness/coverage as queryable, immutable history |
| 11 | Validate against JSON schema before any write | Fail closed at the trust boundary |
| 12 | Git-ignore everything rebuildable | Small, fast repo; artifacts regenerate on command |
| 13 | Serve API + console from **one origin** on one small box; publish snapshots to **R2**; Cloudflare at the edge | The snapshot is immutable and the API read-only, so servers are stateless — scaling is replication (`pull snapshot; run uvicorn`), not a bigger database. Managed Postgres/D1 scale vertically and meter per query, and would cost a DuckDB port to *lose* the snapshot model. Single origin means no CORS and no frontend change. Issue 174 |
| 14 | `/products/lookup` **refuses** above 10,000 rows served (`400`) instead of truncating or paginating | It is the only endpoint whose grain multiplies — `(vendor, product, cve_id, window)` reaches 158,517 rows / 77.9 MB for one product — and a public API cannot rely on a frontend guard. Truncating serves the alphabetically-first CVEs, a wrong answer shaped like a right one (issue 155); paginating turns one request into ~800 uncacheable cursor URLs and legitimizes pulling it all. The bound counts **rows**, not CVEs — counting CVEs is what let `cisco / ios` (613 CVEs, 67,788 rows) slip the frontend guard. Issue 178 |
| 15 | **The published bundle serves every mart it writes** — no dataset is exported and then withheld | `cve_catalog_mart` was carved out of `/downloads` *and* `/bundle/…`, so 261.5 MB per snapshot (32% of it) was written, retained, and pruned unreachable. The carve-out's reason — one row per CVE is "too large for a **browser**" — died with issues 151/152, which took DuckDB-WASM out of the console entirely; no page loads a bundle file now. Serving it is what makes the topology's escape valve (row 13) real: the heaviest callers of `/cves` and `/search` get a Parquet at R2's zero egress, the same "bulk goes to the Parquet" rule row 14 already relies on. The manifest is now the single contract — what is published, what is listed, and what resolves are one list. Issue 175 |
| 16 | `/search` is bounded on **concurrent work**, not on the query or its output — over capacity it sheds a retryable `503` | It is the one endpoint whose cost is not proportional to what it returns (~0.5–1.5 s of CPU at `limit=1` as at `limit=200`), and varying `q` gives every request its own cache key, so row 13's edge caching cannot absorb it. Making the query cheaper was measured and does not work: `match_bm25` already restricts itself to the query terms' postings, so the prefilter gains 0.8–1.2×, restructuring gains 1.2–1.7×, hand-rolled BM25 diverges from DuckDB's own results, and conjunctive matching returns zero rows for ordinary queries. Bounding the *query* fails because no property separates legitimate from hostile — a plausible 6-term query out-costs an 8-term pathological one — and the same query timed 3.75 s and 1.83 s on two runs, so any threshold would be tuned to noise. Concurrency is sized off the host's cores instead, which needs no such measurement. Issue 181 |
