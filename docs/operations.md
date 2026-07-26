# Operations runbook — commands, failure modes & recovery

This is the **"a run failed, now what?"** guide. It catalogs the command surface, the failure
modes, the exit-code contract, and the recovery procedure for each. For the *why* behind the
design, see [`architecture.md`](architecture.md); to get set up, see [`setup.md`](setup.md).

> **The one rule to remember:** every stage is **idempotent and resumable**, so the default
> recovery action is **"re-run the same command."** No stage advances its high-water mark
> until its work is durably persisted, so a re-run resumes the interrupted window rather than
> skipping or double-counting data.

---

## 1. Command surface

### Normal operation — the recurring schedule

Four independent jobs, each idempotent and safe to run while any *other* is running (they
write disjoint datasets; the shared runs ledger retries through lock collisions). Each job
will **not** run concurrently with a second copy of *itself*, though: a per-stage lock makes
the second invocation exit **3** immediately without doing work (see §2 and §3.8):

```bash
python -m src.pipeline                    # per cycle (e.g. daily): CVEs, bronze -> silver -> gold -> publish
python -m src.silver.refresh_dictionary   # daily/weekly: CPE title/deprecation deltas
python -m src.silver.refresh_kev          # daily: CISA KEV catalog (exploited-in-the-wild)
python -m src.silver.refresh_epss         # daily: EPSS scores (they change every day)
python -m src.silver.refresh_cwe          # monthly: MITRE CWE names (nearly static)
```

Ordering does not matter *for correctness*: gold is rebuilt in full from whatever silver is
current, so a refresh landing after a cycle simply shows up in the *next* gold rebuild (or
run `python -m src.load` to fold it in immediately). One-time setup — the bulk CPE dictionary
download (`python -m src.silver.bulk_dictionary`) — is done once per environment; after
that, `refresh_dictionary` keeps it current forever (see §3.7 for the rare exceptions).

### Recommended daily schedule (the order to actually run)

While ordering is not required for correctness, this order maximizes **same-day freshness** —
the enrichment jobs see the CVEs this cycle just ingested, and a final gold rebuild folds
everything in at once:

```bash
python -m src.pipeline                    # 1. ingest today's CVEs (bronze->silver->gold->publish), advance last_run
python -m src.silver.refresh_kev          # 2. KEV   -> silver
python -m src.silver.refresh_epss         # 3. EPSS  -> silver (filtered to CVEs now in silver)
python -m src.silver.refresh_cwe          # 4. CWE   -> silver
python -m src.silver.refresh_dictionary   # 5. CPE title/deprecation deltas -> re-resolve touched criteria
python -m src.load                        # 6. rebuild gold, folding in steps 2-5' enrichment
python -m src.publish                     # 7. export the freshly-built gold as a new serving snapshot
```

Why this order: step 1 brings silver current **before** enrichment, so `refresh_epss` (filtered
to CVE ids already in silver) and `refresh_dictionary` (resolves silver `criteria`) enrich
today's new CVEs *this* cycle instead of next. Steps 2–5 write disjoint datasets and are
order-independent among themselves. The pipeline in step 1 already built gold (and published a
snapshot of it — the cycle ends with a publish since issue 129), but steps 2–5 land after it,
so step 6 is a final gold rebuild that folds today's enrichment in immediately.
Step 7 then publishes that rebuilt gold to `data/serve/` so the serving layer tracks the same
day's data — it must run **last**, after the final gold rebuild, because it is a read-only
export of the warehouse (see the publish section above). It never touches NVD or silver and is
always safe to re-run.

**Typical timing** (measured 2026-07-04, ~15 h ingest window, NVD API key set; all exit 0):

| Step | Job | Elapsed | Notes |
|------|-----|---------|-------|
| 1 | `src.pipeline` | ~3 min | network-bound sweep; scales with window size / CVE volume |
| 2 | `refresh_kev` | ~1 min | mostly the CISA bulk download |
| 3 | `refresh_epss` | ~20 s | ~345k scores (was ~3.2 h before the bulk-write fix) |
| 4 | `refresh_cwe` | ~20 s | ~970 definitions |
| 5 | `refresh_dictionary` | seconds–minutes | seconds when nothing changed; a couple of minutes on a large delta |
| 6 | `src.load` | ~1.5 min | full star + marts rebuild over ~345k CVEs |
| 7 | `src.publish` | seconds–minute | read-only export of the built marts to a new `data/serve/` snapshot |

End-to-end ≈ **6–8 minutes**. Cadence tuning: steps 1–3 genuinely change daily; `refresh_cwe`
can drop to weekly/monthly (MITRE publishes rarely); `refresh_dictionary` is cheap enough to
keep daily. Because each job exits fast and holds a per-stage lock, wiring steps 1–7 as a single
scheduled script is safe — if a slow NVD day makes one run overrun into the next tick, the
overlapping run exits **3** (§3.8) instead of double-hammering NVD.

### Steady state (the default operating mode)

```bash
python -m src.pipeline          # run (or resume) ONE incremental medallion cycle
```

One cycle: sweep each feed's `[last_run, now]` window into **bronze** → derive **silver** from
just the touched bronze partitions → rebuild **gold** (DuckDB star + marts) into the live
warehouse → **publish** a fresh serving snapshot from the rebuilt marts (issue 129) — in
sequence, each stage recorded to the runs ledger. `last_run.txt` advances only after gold
rebuilds (before publish, so a failed publish never forces a re-sweep). A publish failure is
contained: the cycle still exits 0 with a `WARNING` line, the prior snapshot stays served (the
atomic `current` pointer never advanced), and the next cycle simply publishes again from the
live warehouse.

### Warehouse rebuild (no network, anytime)

```bash
python -m src.load              # gold ← silver, into the LIVE warehouse (default)
python -m src.load --scratch    # gold ← silver, into the non-authoritative scratch warehouse
python -m src.load --legacy     # retired JSON-store build (stores archived in issue 008)
```

### Publish — versioned serving snapshot (no network, anytime)

```bash
python -m src.publish                          # publish current warehouse -> data/serve/
python -m src.publish --warehouse PATH --serve-root DIR --retain N
```

A **pure export**: opens the built warehouse **read-only** (never NVD, silver, or the live
warehouse) and writes a versioned, immutable snapshot under
`data/serve/snapshots/<snapshot_id>/` — one Parquet + one CSV per registered mart, a
read-only `serve.duckdb` holding the marts, and a `manifest.json` (snapshot id, build
timestamp, producing ledger run id, per-dataset row counts, and data high-water marks:
max published date, EPSS score date, KEV catalog date). The `current` pointer file is then
flipped **atomically**, so a reader never sees a half-written snapshot and a mid-publish
failure leaves `current` on the prior snapshot. Serving layers read snapshots here, never
the live warehouse — this is why the gold rebuild and serving never contend on DuckDB's
single-writer file. Recorded to the runs ledger under the `publish` stage and guarded by
the `publish` per-stage lock (a second concurrent run exits **3**, §3.8); re-publish is
idempotent. Retention keeps the last **N** snapshots (`--retain`, default 5, env
`SERVE_RETAIN`) and prunes older ones — **never** the one `current` points at, so a bad
publish is always rollback-able. Being a read-only export, it is always safe to re-run.

### Read API — snapshot-backed HTTP server (long-running)

```bash
python -m src.serve                            # serve data/serve/ on 127.0.0.1:8000
# host/port via SERVE_API_HOST / SERVE_API_PORT
```

A long-running **read-only** HTTP API (FastAPI/uvicorn) that serves from the current
published snapshot — it opens the snapshot's `serve.duckdb` **read-only** and never touches
the live warehouse, so it never contends with the gold rebuild. It **hot-swaps** when the
`current` pointer advances (a new publish), with no restart. Every **data** response carries
`ETag: "<snapshot_id>-<build_id>"` and `Cache-Control: public, no-cache`, so clients/CDNs
cache and revalidate cheaply (a conditional GET returns `304` while both are unchanged).
The validator names the **serving code** as well as the snapshot (issue 171) because a
response body depends on both: deploys and publishes are deliberately decoupled here, and
on the snapshot id alone a serve-code fix reached a cold browser but never a warm one,
which kept revalidating against the old id and being handed an empty `304` until the next
publish. The `build_id` is a hash of `src/`'s Python source computed once at startup, so
**restarting the server is what picks up a code change** — no publish and no cache-busting
step needed. The
static assets under `/dashboards/` keep the `no-cache` half but are validated by a hash of
their **content** (issue 162): their bytes have nothing to do with which snapshot is
current, so a frontend fix reaches browsers without waiting for a publish, and a publish
does not re-send the 35 MB of unchanged vendored libraries. Only
parameterized SQL is ever executed — users can never submit SQL. Unlike the batch stages it
holds no run-lock and writes no ledger row (it is a reader, not a stage); it can be started,
stopped, and re-started freely. `GET /health` returns the snapshot id, build time, and data
high-water marks (`503` until the first publish). The endpoint surface: `/cves` (filterable,
keyset-paginated list) and `/cves/{id}` off the catalog mart; `/search` (full-text over
descriptions, via the snapshot's FTS index; **at most `SEARCH_CONCURRENCY` searches run at
once**, further ones shed with a retryable `503` — issue 181, see below); one endpoint per aggregate mart under
`/aggregates/{severity-trends|weaknesses|remediation|vendors|methodology|exploitability}`
plus `/aggregates/cwe-top-25` (a ranking over `weakness_mart` for a requested year — no
extra table); the signal endpoints `/kev/deadlines` (the KEV worklist ranked
ransomware-first, `?limit=` for a top-N — issue 146), `/activity/recent` (the console's
two danger-ranked strands, newly-published and still-active, with NVD's mass-modify days
collapsed and reported — issue 144; the one endpoint that aggregates at request time) and
`/stats/headline` off their marts; `/products/lookup` (the "is my version affected?"
check off `product_lookup_mart` — vendor/product names fold case and `_`↔space, so the
CPE-token and display forms both match; **bounded to 10,000 rows served**, refusing with a
`400` above that rather than truncating — issue 178, see below) and `/products/suggest`
(ranked autocomplete off `product_index_mart`); `/downloads` (the per-mart file index —
**every** published mart, the per-CVE `cve_catalog_mart` included since issue 175) with the versioned,
immutable `/bundle/<snapshot_id>/marts/<file>` URLs behind it (CORS + range reads +
one-year `immutable` caching, for DuckDB-WASM and bulk retrieval); and the static
**dashboard pages** under `/dashboards/` (issue 138) — plain HTML/JS, no build step. The
**console** under `/dashboards/console/` (issues 152–157) is the current frontend: five
tabs, entirely **JSON-API-only**: issues 151/152 took DuckDB-WASM out of the page load, so
no console tab fetches a bundle file or loads the vendored `duckdb-eh.wasm`. The six legacy
dashboard URLs are forwarding addresses into it. This is why a static-only deployment is not
an option — the pages need this API, not just a file host.

**Deployment topology** (issue 174, map #141): one small box runs **both** the pipeline and
this API, serving the JSON API and `/dashboards` at a **single origin** — so no CORS on the
API routes and no `api-base` override is needed. Snapshots are published to **Cloudflare
R2** (zero egress, 14-day lifecycle expiry) and read back from there, which is what lets a
second server be added later as a pure reader with nothing re-plumbed; local `SERVE_RETAIN`
is correspondingly small. Cloudflare's free plan fronts it for TLS/DNS/CDN. TLS and process
supervision are the host's concern; **scaling is by replication, not by upgrade** — the
snapshot is immutable and the API read-only, so replicas need no coordination. Three changes
that topology requires are not yet built: publishing to R2 (issue 176, which also drops the
CSV copies), letting shared caches serve without revalidating (issue 177 — see the
`no-cache` note above, which describes today's behaviour), and bounding `/products/lookup`
(issue 178, below).

**The bundle carries every mart** (issue 175, map #141). `cve_catalog_mart` used to be
exported into each snapshot and then withheld from both `/downloads` and `/bundle/…`, so
261 MB per snapshot was written, retained, and pruned without any route able to fetch it.
The carve-out's stated reason was that one row per CVE is *too large to ship to a browser* —
a browser constraint that issues 151/152 dissolved when they took DuckDB-WASM out of the
console, after which no page loads a bundle file at all. It is now served like any other
mart, which is what makes the escape valve in the topology above real: the heaviest callers
of `/cves` and `/search` have a Parquet to pull instead, at R2's zero egress. **Note for
issue 176:** this does not change snapshot size (the bytes were always written) — it moves
the *downloadable* bundle after the CSV drop from ~31 MB to ~88 MB, since the catalog's
57.31 MB Parquet is now part of it.

**Bounding `/search` — on concurrency, not on the query** (issue 181, map #141). Search is
the one endpoint whose cost is not proportional to its output: ranking costs ~0.5–1.5 s of
CPU regardless of `?limit=` (measured **1.05 s at `limit=1`, 1.21 s at `limit=200`**),
because the cost is BM25 over the matched postings, not the rows served. Varying `q` also
gives every request its own cache key, so the edge caching in issue 177 cannot absorb it the
way it absorbs the parameterless aggregates.

*Making the query cheaper was tried first and does not work.* Measured against snapshot
`20260724T184528Z-fb8a001a` (352,491 CVEs): the FTS prefilter issue 181 proposed gains
**nothing** (0.8–1.2×) because `match_bm25` already restricts its computation to the
postings of the query's own terms — it does *not* score every row, despite what the
unfiltered-looking SQL suggests. Ranking at the index and fetching wide rows only for the
survivors gains **1.2–1.7×**, and every hand-rolled variant that went further **diverged
from DuckDB's own results**, because it must re-implement the tokenizer, Porter stemmer and
571-entry stopword list. Conjunctive matching returns **zero rows** for ordinary queries like
`heap-based buffer overflow in the linux kernel network driver`.

*Bounding the query itself was rejected on the measurements.* No property of a query
separates legitimate from hostile: a plausible 6-term analyst query (`authentication bypass
allows unauthenticated attacker to gain admin`) out-costs an 8-term pathological one, and
raw postings mispredict too (310,377 postings cost more than 618,284). Worse, the same query
timed **3.75 s and 1.83 s on two runs** — any threshold would have been tuned to noise.

So the bound is on the **resource**: at most `SEARCH_CONCURRENCY` searches run at once
(default **half the host's cores**, leaving the rest for the cheap endpoints and the daily
pipeline that shares the box), each waiting up to `SEARCH_ADMISSION_WAIT` seconds for a slot
— a brief overlap is ordinary traffic, not overload — before being shed with a `503`
carrying `{"status": "search_busy"}` and a `Retry-After`. It is distinct from the
no-snapshot `503`, which has no `Retry-After` because it does not clear on its own. Sizing
off cores rather than off timings is the point: it needs no measurement that varies run to
run. Measured on the real snapshot, 12 concurrent searches at capacity 2 → **2 served at
normal latency, 10 shed in ≤0.38 s**; the same burst unbounded made **every** caller wait
**5.06 s**. The bound is deliberately in-process rather than an edge rule, by the same
argument issue 174 used for the cache header — a contract living only in vendor config is
invisible to the repo and lost on any move off that vendor — and per-process is the right
grain under that decision's scaling path, since replicas are independent readers of an
immutable snapshot with nothing to coordinate.

**Bounding `/products/lookup`** (issue 178, map #141). A public, unauthenticated API cannot
rely on a frontend guard, and `product_lookup_mart`'s grain — `(vendor, product, cve_id,
version window)` — is the one grain that multiplies: `linux / linux kernel` is 158,517 rows
(**77.9 MB** of JSON) and `cisco / ios` is 67,788 rows from only 613 CVEs. The endpoint
serves at most **10,000 rows** and otherwise returns `400` with `matched_rows`, `limit` and
a `bulk_url`; it **never truncates**, because a capped lookup would serve the
alphabetically-first CVEs of a product — a wrong answer wearing the shape of a right one
(issue 155). The refusal names `?version=` as the remedy, which genuinely works: `cisco /
ios @ 15.2` is 133 rows, and every heavy product lands under 4 MB once a version is named.
Genuine bulk callers are pointed at the Parquet, which is **cheaper than the JSON it
replaces** — the whole 2.5M-row mart is 24.55 MB, under a third of one product's response.

The bound counts **rows served**, not CVEs and not rows scanned. Rows are what govern the
payload (issue 155's frontend guard read `/products/suggest`'s distinct-CVE `cve_count`,
which is why `cisco / ios` slipped through it), and gating on rows *scanned* would refuse
`cisco / ios @ 15.2` — a 133-row answer — killing the remedy the refusal names. Note when
implementing: the version filter runs in Python **after** the fetch, so adding a `LIMIT` to
the existing SQL would cut rows *before* the version test and silently truncate. The gate is
`COUNT(*)` first (0.03 s, materializing nothing), then materialize. A version query first
narrows in SQL by dropping unbounded rows whose `version` is neither `ANY` nor the one
asked for — lossless, since that mirrors `_covers`'s own else-branch — which takes `cisco /
ios` from 67,788 candidates to 204.

Audited at the same time: `/products/lookup` is the **only** endpoint with unbounded output.
The whole-mart aggregates stay parameterless (that is what caches best) because they are
grouped rollups grained on `year × a small dimension` — the largest, `/aggregates/weaknesses`,
is 5,130 rows / ~450 KB and grows by hundreds of rows a year, not with the catalog. Separately,
`/search` bounds its output but not its work (issue 181).

### CPE dictionary titles — bulk download + local resolve (preferred)

```bash
python -m src.silver.bulk_dictionary [--download-only | --resolve-only]
```

Two steps, both recorded to the runs ledger. **Download** pages the *entire* NVD CPE
dictionary (~1.8M entries ≈ 180 max-size pages) into `data/silver/cpe_dictionary_full/`,
landing each page atomically; an interruption or NVD outage resumes from the last landed
page (exit 2, same re-run-to-resume contract as the sweep). **Resolve** then matches
every unresolved silver `criteria` against that local copy — cpeMatchString-like
wildcard semantics, zero API calls — and merges the titles into the silver dictionary
Parquet.

### CPE dictionary incremental refresh (keep the mirror fresh)

```bash
python -m src.silver.refresh_dictionary
```

Fetches only the dictionary entries NVD **modified since the last refresh**
(`lastModStartDate` window, auto-chunked to NVD's 120-day cap — typically a page or two),
lands them as `updates-*.parquet` beside the bulk pages (updates override pages per
`cpe_name`), and **re-resolves the affected criteria** so retitles/deprecation flips
propagate into the serving catalog. The window is stamped in
`cpe_dictionary_full/refresh_state.json` only after a fully successful run; a first
refresh baselines from the oldest bulk page's mtime. Run it on the same cadence as the
KEV/EPSS/CWE refreshes (daily/weekly) — it is cheap, idempotent, and replaces any need
to periodically re-download the full dictionary. Runtime is **seconds to a couple of
minutes**: the re-resolve indexes only the touched `(vendor, product)` buckets and rewrites
the serving catalog with a bulk JSON load — not the hours the old full-index reload +
row-by-row write cost (see [`architecture.md` §4/§6](architecture.md)). A run that appears
to hang for *hours* is a regression, not normal.

### CPE dictionary title harvest (legacy per-name path)

```bash
python -m src.silver.harvest_dictionary [--limit N] [--batch-size N]
```

The original one-request-per-name harvest. Still works and still skips known names, but
at ~50 req/30s a ~370k-name backlog needs days of continuous NVD uptime — use
`bulk_dictionary` for anything more than a small top-up.

### Enrichment refresh jobs (KEV / EPSS / CWE — separate, decoupled from the sweep)

```bash
python -m src.silver.refresh_kev    # CISA KEV known-exploited catalog  -> data/silver/kev/
python -m src.silver.refresh_epss   # FIRST.org EPSS daily scores       -> data/silver/epss/
python -m src.silver.refresh_cwe    # MITRE CWE catalog (names)         -> data/silver/cwe_catalog/
```

Three standalone, idempotent reference-refresh jobs that enrich the gold star (KEV/EPSS
signals on `cve_fact` + `kev_dim`; readable names on `cwe_dim`) and drive the three
enrichment marts. Each is a **single bulk download → full-snapshot replace** of its silver
Parquet, recorded to the runs ledger under its own stage (`kev_refresh` / `epss_refresh` /
`cwe_refresh`). They run **on their own schedule, OUTSIDE the steady-state critical path** —
exactly like the CPE dictionary harvest, and for the same reason: their daily cadence is
decoupled from the NVD sweep, and each writes a **distinct** silver dataset, so they never
block or conflict with each other, with the harvest, or with a running cycle (gold simply
reads whatever silver is current). Feed URLs are overridable via `CISA_KEV_URL` /
`EPSS_FEED_URL` / `CWE_CATALOG_URL`; KEV and EPSS need no API key. EPSS keeps the latest
snapshot only and is filtered to CVE ids already in silver. Being full-snapshot replace,
they are always safe to re-run — the default recovery action is just to run the job again.

### Offline tier rebuilds (no network)

```bash
python -m src.bronze                       # launch/resume the bronze sweep, or check status
python -m src.silver.from_bronze [--since YYYY-MM-DD]   # rebuild silver from bronze
python -m src.silver                       # union the legacy JSON stores into silver
```

### Migration harness (issue 008 — mostly historical now)

```bash
python -m src.migrate validate [--allow-superset] [--tolerance N]
python -m src.migrate lineage  [--with-legacy-union]
python -m src.migrate promote  --confirm [--allow-superset]
```

See [`lineage.md`](lineage.md) for the migration/cutover procedure.

### Retired legacy entry points (kept for reference / tests)

```bash
python -m src.pipeline.run_pipeline           # legacy fetch→JSON-store path
python -m src.pipeline.backfill_cpe_dictionary  # legacy title backfill (re-fetched CVEs)
```

---

## 2. Exit-code contract

| Exit | Meaning | What to do |
|------|---------|-----------|
| `0` | Success — the cycle/job completed. | Nothing. |
| `2` | **Resumable pause.** NVD is persistently unavailable (steady-state `CircuitOpen`) or the harvest breaker tripped (`HarvestAborted`). Progress is **preserved**; no traceback. | **Re-run the same command** once NVD recovers. It resumes the same window. |
| `3` | **Already running.** Another instance of this same stage holds its lock (`… skipped - stage '<stage>' is already running …`). No work was done; no traceback. | Nothing — the first run is still going. If you're certain it isn't, see §3.8 (stale lock). |
| non-zero (other) | An unexpected error propagated (with traceback). | Read `logs/pipeline.log`, fix the cause, re-run. Durable progress is still preserved. |

Exit `2` is the designed-for "wait and retry" signal — safe to wire into a scheduler that
re-runs on non-fatal exit.

---

## 3. Failure-mode catalog

Each entry: **symptom → what happened → recovery.** All of these are logged explicitly, so a
misbehaving run is diagnosable from `logs/pipeline.log` alone.

### 3.1 NVD transient errors (503 / 5xx / 429 / read-timeout)

- **Symptom:** `WARNING` retry lines, occasional slowness.
- **What happened:** NVD is *flaky*. `_request_with_retry` retries up to `NVD_MAX_ATTEMPTS`
  (default 8) with capped exponential backoff (`NVD_BACKOFF_CAP`, 60s) and honors
  `Retry-After`.
- **Recovery:** none needed — this is normal NVD behavior, absorbed automatically. If it's
  *constant*, NVD is likely down → see 3.2.

### 3.2 NVD persistently down (circuit breaker trips)

- **Symptom:** the cycle prints `Cycle paused - NVD persistently unavailable …`, exits **2**,
  no traceback. (Harvest equivalent: `harvest aborted …` and exit 2.)
- **What happened:** the sliding-window failure-rate breaker decided NVD is *down*, not flaky,
  and stopped cleanly rather than draining the retry budget on every request. Bronze progress
  and the durable cursor are intact; `last_run` was **not** advanced.
- **Recovery:** wait for NVD, then **re-run the same command.** It resumes the pinned window
  from the cursor. The harvest persists everything gathered before the trip and records a
  `failed` `dictionary_harvest` ledger row with resume context.

### 3.3 Run interrupted (Ctrl-C, crash, power loss) mid-cycle

- **Symptom:** the process died partway; a `data/bronze/sweep_<feed>.cursor.json` and/or
  `data/processed/fetch_state.json` is present.
- **What happened:** a stage was mid-window. The durable cursor + `last_run` mark exactly what
  was durably persisted; the high-water mark did not advance past it.
- **Recovery:** **re-run the same command.** The sweep resumes the cursor's pinned window
  (and *ignores* a start derived from `last_run` until that campaign completes). Silver's
  replace-if-newer upsert makes any re-landed overlap harmless — no skips, no double-counts.

### 3.4 Schema validation failure

- **Symptom (legacy path):** `ERROR … <store> schema validation failed for <cve_id>: <reason>
  — batch not written`, run aborts non-zero.
- **What happened:** a record failed its JSON schema at the trust boundary; the batch was
  **not** written (fail-closed). In the medallion path, a malformed *silver* payload is instead
  **quarantined** to the `_rejects` dataset and the rest of the batch proceeds.
- **Recovery:** inspect the offending `cve_id`/payload in the log (or `_rejects`). If it's a
  genuine NVD oddity, the quarantine already isolated it; if it's a schema/transform bug, fix
  the code and replay (`python -m src.silver.from_bronze` — no NVD re-fetch needed).

### 3.5 CPE title harvest stalls or aborts

- **Symptom:** harvest is very slow, or exits 2 with `harvest aborted …` (or the bulk
  download exits 2 with `Bulk download paused …`).
- **What happened:** the CPE API is rate-limited (~50 req/30s with a key) and NVD throws
  frequent 503 storms, so the *per-name* harvest cannot finish a large backlog. A breaker
  trip / download pause means NVD is down right now.
- **Recovery:** prefer the bulk path — `python -m src.silver.bulk_dictionary` downloads the
  whole dictionary in ~140 pages (resumable per page) and resolves criteria locally with
  zero further API calls. The per-name `harvest_dictionary` remains for small top-ups. The
  core warehouse is **never** affected either way (titles only enrich; unresolved products
  show `NULL`). This is by design — see [`architecture.md` §6](architecture.md).

### 3.6 Warehouse build fails mid-load

- **Symptom:** `python -m src.load` (or the gold step of a cycle) errors.
- **What happened:** the star + marts build in **one transaction**, so a mid-load failure
  **rolls back** to the prior good warehouse — there is never a half-built warehouse on disk.
- **Recovery:** fix the cause (usually a malformed silver Parquet or a SQL change) and re-run
  `python -m src.load`. It's a full idempotent rebuild; safe to run anytime, never touches NVD.

### 3.7 CPE dictionary mirror problems — and when a bulk re-download IS required

The mirror (`data/silver/cpe_dictionary_full/`) is designed so a **re-download is never
part of normal operation**: NVD never deletes dictionary entries (deprecation arrives as a
modification), so `refresh_dictionary` can bring an arbitrarily stale mirror current — its
window auto-chunks to NVD's 120-day cap, so even a year-long gap is a handful of requests.

- **Refresh exits 2 (`Dictionary refresh paused`):** NVD is down. The window stamp was not
  advanced; re-run the same command later. Landed updates from the aborted run are harmless
  (idempotent — newest file wins per `cpe_name`).
- **`refresh_state.json` deleted or missing:** not a problem. The next refresh baselines
  from the oldest bulk page's file mtime and re-covers everything since — slower, but
  correct (upsert).
- **Stale titles suspected** (a product NVD retitled/deprecated still shows old data):
  run `python -m src.silver.refresh_dictionary` — modified entries mark their
  `(vendor, product)` criteria stale and force a re-resolve. If a specific criteria still
  looks wrong afterwards, delete `data/silver/cpe_dictionary/data.parquet` and run
  `python -m src.silver.bulk_dictionary --resolve-only` to rebuild the entire serving
  catalog from the mirror (fully local, no API calls; a few minutes — the full-index load
  plus a bulk JSON rewrite, no longer the hours the old row-by-row write took).
- **Re-download IS required only when the mirror itself is lost or damaged:** page files
  deleted/corrupted (e.g. disk failure, a bad copy that truncated Parquets — symptom:
  DuckDB `IO Error`/`Invalid Parquet file` from `load_full_index` or `resolve_criteria`),
  or file mtimes destroyed *and* `refresh_state.json` lost together (the baseline would
  be wrong). Recovery: delete `data/silver/cpe_dictionary_full/` entirely and re-run
  `python -m src.silver.bulk_dictionary` (~180 pages, resumable per page, a few hours).
  The serving catalog and warehouse are unaffected while it runs.

### 3.8 Stage skipped — "already running" (exit 3)

- **Symptom:** a job prints `… skipped - stage '<stage>' is already running (pid N on HOST
  since …). Not starting a second run.` and exits **3**. Nothing was written.
- **What happened:** a per-stage lock (`data/locks/<stage>.lock`) is held by another live
  instance of the same job — usually a previous run that is still going (e.g. a slow
  `refresh_dictionary`) overlapping the next scheduler tick, or a manual re-run on top of a
  scheduled one. This is the guard working as designed: it prevents two copies from doubling
  the NVD request rate and racing on the same Parquet.
- **Recovery:** normally **none** — let the first run finish; the scheduler's next tick will
  succeed. Confirm the holder is real with the pid in the message (or check the ledger for an
  in-flight stage). **Stale lock (rare):** if the holding process is genuinely gone (hard
  crash/power loss) the *next* run detects the dead pid and reclaims the lock automatically —
  so simply re-running clears it. Only if that somehow fails, delete the specific
  `data/locks/<stage>.lock` by hand and re-run. The lockfile is ephemeral coordination state
  (git-ignored); deleting it never affects data.

### 3.9 Antivirus quarantines a pipeline file mid-write

- **Symptom:** a stage dies with `_duckdb.IOException: IO Error: Cannot open file "…":
  Operation did not complete successfully because the file contains a virus or potentially
  unwanted software.`
- **What happened:** an on-access scanner inspected a file the pipeline had just written and
  quarantined it before DuckDB could open it. It is a **false positive**: CVE descriptions
  quote real exploit payloads, so a partition holding an XSS proof-of-concept can match a
  scanner's JavaScript-obfuscation heuristic (Defender's `VirTool:JS/Anomelesz.A`). Confirm
  with `Get-MpThreatDetection` in an elevated PowerShell (Defender), which names the file.
- **Data safety:** every writer stages to a temp sibling and `os.replace`s it into place, so
  the live Parquet is either the old file or the whole new one — never a partial. A
  quarantined run leaves committed data intact and holds no lock (the temp is cleaned up on
  the way out). Re-running is safe; silver is an idempotent upsert.
- **Recovery:** re-run the stage. The plain-text NDJSON intermediate that made this likely is
  gone (architecture.md row 9d) — rows now reach DuckDB as a bound payload, so the only files
  written are Parquet and gzipped bronze, neither of which trips text heuristics. If a scanner
  flags one of *those* anyway, exclude the data directory rather than disabling the scanner:
  `Add-MpPreference -ExclusionPath "<repo>\data"` (elevated; per machine).

---

## 4. The `last_run.txt` high-water mark — operator semantics

`data/last_run.txt` is the **window start** for the next cycle (`[last_run, now]`). Editing it
is a supported operation, with these rules:

- **Moving `last_run` *backward* is safe — and is how you backfill/reprocess.** Every tier is
  idempotent: bronze is append-only, silver replaces-if-newer by `cve_id` (older data can
  never downgrade a newer row), gold is a full rebuild. The only cost is redundant fetching and
  a wider silver read. **This is the correct way to fill a gap or reprocess a window.**
- **Moving `last_run` *forward* skips data — do not do it to "catch up."** The interval
  `[old, new]` is never swept, so CVEs published in that gap never reach the tiers. It's
  recoverable (move `last_run` back over the gap and re-run), and the **modified** feed will
  re-land any gap CVE that is *later* modified — but a gap CVE never modified again stays
  missing until you deliberately backfill. Forward-jumping reduces completeness; it does not
  advance progress.
- **Mind an in-flight sweep cursor.** If an interrupted sweep left
  `data/bronze/sweep_<feed>.cursor.json`, the sweep resumes that cursor's pinned window and
  **ignores** the start derived from `last_run` until the campaign completes. When repositioning
  `last_run`, let any in-flight sweep finish (or remove its cursor) first, or the edit won't
  take effect for that feed.

> **Don't trust `last_run.txt` alone for "what ran."** It's only a coarse high-water mark.
> The runs ledger is the source of truth — see §5.

---

## 5. The runs ledger — answering "did it actually run?"

The append-only ledger (`data/runs_ledger.duckdb`) records **one row per stage run**, on both
success and failure, with the window, pages, rows in/out, status, error, and timing. Use it to
confirm freshness and coverage rather than trusting `last_run.txt`.

```python
from src.ledger.runs_ledger import RunsLedger
r = RunsLedger()

r.last_run(stage="gold_load")          # most recent gold rebuild (freshness)
r.last_run(stage="bronze_sweep", feed="modified")
r.coverage_over_time(stage="bronze_sweep")   # rows landed per day (coverage growth)
r.all_runs()                            # full audit trail, newest first
```

Or query the DuckDB file directly:

```bash
python -c "import duckdb; print(duckdb.connect('data/runs_ledger.duckdb').sql(\"SELECT stage, feed, status, window_start, window_end, rows_written, ended_at FROM runs ORDER BY ended_at DESC LIMIT 20\"))"
```

Recorded stages: `bronze_sweep` (per feed), `silver_from_bronze`, `gold_load`,
`dictionary_bulk_download` / `dictionary_resolve` / `dictionary_refresh` (the bulk CPE
dictionary path and its incremental refresh), `dictionary_harvest` (legacy per-name),
the enrichment refreshes `kev_refresh` / `epss_refresh` / `cwe_refresh`, `publish` (the
serving-snapshot export) (+ retired legacy stages). A **`failed`** row carries the window and partial
progress, so it agrees with the durable cursor the stage left behind — recovery is informed,
not blind. Use the `*_refresh` rows to audit when each external reference source was last
updated (e.g. `r.last_run(stage="kev_refresh")`).

---

## 6. State & artifact files (where recovery state lives)

| Path | Role | Lifecycle |
|------|------|-----------|
| `data/last_run.txt` | Coarse high-water mark (next window start) | Advanced only after a cycle's gold rebuild. |
| `data/bronze/sweep_<feed>.cursor.json` | In-flight sweep resume point (pinned window + page index) | Present only mid-sweep; pinned across resumes. |
| `data/processed/fetch_state.json` | Legacy in-flight fetch cursor | Present only mid-window on the legacy path; deleted on completion. |
| `data/runs_ledger.duckdb` | Append-only audit history | Immutable; rebuildable. |
| `data/locks/<stage>.lock` | Per-stage run lock (pid+host+start) — see §3.8 | Held only for a run's duration; released on exit; stale locks auto-reclaimed. |
| `data/bronze/…` | Immutable raw replay log | Append-only; never mutated. |
| `data/silver/…` | Typed Parquet | Rebuildable from bronze offline. |
| `data/warehouse.duckdb` | Live gold warehouse | Rebuildable from silver in one transaction. |
| `data/warehouse_scratch.duckdb` | Non-authoritative scratch gold | For validation/experiments. |
| `data/serve/snapshots/<id>/` | Versioned, immutable serving snapshot (mart Parquet+CSV, `serve.duckdb`, `manifest.json`) | Written by `publish`; pruned to the last N; git-ignored, rebuildable. |
| `data/serve/current` | Pointer to the snapshot serving layers read | Flipped atomically on publish; never mid-write. |
| `data/archive/processed-<ts>/` | Archived legacy JSON stores | Retained (not deleted) through the grace period. |
| `logs/pipeline.log` | Full DEBUG trail | Rotating, 5 MB × 5 backups. |

All of these except the source/SQL/schemas are git-ignored and rebuildable — see
[`architecture.md` §10](architecture.md).

---

## 7. Common recovery recipes

**"A cycle paused with exit 2."** NVD is down/persistently failing. Wait, then re-run
`python -m src.pipeline`. It resumes the same window.

**"I think a window got skipped / data looks incomplete."** Confirm via the ledger
(`coverage_over_time`). To backfill: move `data/last_run.txt` **back** to before the gap (after
clearing any in-flight sweep cursor) and re-run `python -m src.pipeline`. Idempotency makes the
overlap safe.

**"The warehouse looks wrong but silver is fine."** Just rebuild gold:
`python -m src.load`. Full idempotent rebuild, no NVD.

**"Silver looks wrong but bronze is fine."** Replay silver from bronze:
`python -m src.silver.from_bronze` (optionally `--since` to bound it). No NVD re-fetch — this
is the payoff of the immutable bronze tier.

**"Titles are missing in the warehouse."** Run the bulk path:
`python -m src.silver.bulk_dictionary` (download once, resolve locally). Resumable; never
blocks the core warehouse.

**"KEV/EPSS signals or CWE names are missing/stale."** Run the relevant refresh, then
rebuild gold: `python -m src.silver.refresh_kev` (or `refresh_epss` / `refresh_cwe`) →
`python -m src.load`. Full-snapshot replace, always safe to re-run; a CVE/CWE absent from a
feed simply stays `FALSE`/`NULL` (never blocks the build). Check freshness in the ledger via
the `kev_refresh` / `epss_refresh` / `cwe_refresh` stages.
