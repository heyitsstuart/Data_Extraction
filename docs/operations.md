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

### Steady state (the default operating mode)

```bash
python -m src.pipeline          # run (or resume) ONE incremental medallion cycle
```

One cycle: sweep each feed's `[last_run, now]` window into **bronze** → derive **silver** from
just the touched bronze partitions → rebuild **gold** (DuckDB star + marts) into the live
warehouse — in sequence, each stage recorded to the runs ledger. `last_run.txt` advances only
after gold rebuilds.

### Warehouse rebuild (no network, anytime)

```bash
python -m src.load              # gold ← silver, into the LIVE warehouse (default)
python -m src.load --scratch    # gold ← silver, into the non-authoritative scratch warehouse
python -m src.load --legacy     # retired JSON-store build (stores archived in issue 008)
```

### CPE dictionary title harvest (separate, rate-limited, resumable)

```bash
python -m src.silver.harvest_dictionary [--limit N] [--batch-size N]
```

Harvests titles/deprecation for distinct CPE `criteria` in silver and merges them into the
silver dictionary Parquet. No CVE re-fetch. Runs once, auto-chunked, persists per chunk.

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

- **Symptom:** harvest is very slow, or exits 2 with `harvest aborted …`.
- **What happened:** the CPE API is rate-limited (~50 req/30s with a key), so a full harvest is
  **ongoing operational work**, not a one-shot. A breaker trip means NVD is down.
- **Recovery:** re-run `python -m src.silver.harvest_dictionary` — it skips names already in
  the dictionary and resumes. The core warehouse is **never** affected (titles only enrich;
  un-harvested products show `NULL`). This is by design — see
  [`architecture.md` §6](architecture.md).

### 3.6 Warehouse build fails mid-load

- **Symptom:** `python -m src.load` (or the gold step of a cycle) errors.
- **What happened:** the star + marts build in **one transaction**, so a mid-load failure
  **rolls back** to the prior good warehouse — there is never a half-built warehouse on disk.
- **Recovery:** fix the cause (usually a malformed silver Parquet or a SQL change) and re-run
  `python -m src.load`. It's a full idempotent rebuild; safe to run anytime, never touches NVD.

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
`dictionary_harvest`, the enrichment refreshes `kev_refresh` / `epss_refresh` /
`cwe_refresh` (+ retired legacy stages). A **`failed`** row carries the window and partial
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
| `data/bronze/…` | Immutable raw replay log | Append-only; never mutated. |
| `data/silver/…` | Typed Parquet | Rebuildable from bronze offline. |
| `data/warehouse.duckdb` | Live gold warehouse | Rebuildable from silver in one transaction. |
| `data/warehouse_scratch.duckdb` | Non-authoritative scratch gold | For validation/experiments. |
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

**"Titles are missing in the warehouse."** Run the harvest:
`python -m src.silver.harvest_dictionary`. Resumable; never blocks the core warehouse.

**"KEV/EPSS signals or CWE names are missing/stale."** Run the relevant refresh, then
rebuild gold: `python -m src.silver.refresh_kev` (or `refresh_epss` / `refresh_cwe`) →
`python -m src.load`. Full-snapshot replace, always safe to re-run; a CVE/CWE absent from a
feed simply stays `FALSE`/`NULL` (never blocks the build). Check freshness in the ledger via
the `kev_refresh` / `epss_refresh` / `cwe_refresh` stages.
