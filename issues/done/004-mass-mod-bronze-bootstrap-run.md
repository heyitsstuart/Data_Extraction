## Parent PRD

`issues/prd.md`

## What to build

Execute the perishable, one-time bronze bootstrap: a backward-dated **modified-feed**
sweep that captures near-complete historical raw payloads (including the CPE
`criteria` strings) while NVD's mass-modification window is open.

This is an operational run of the resumable sweep (slice 002), not new code. Choose a
`since` set just before the mass-modification timestamp so the modified feed re-emits
the re-stamped catalog, then run the sweep to land it all to bronze, monitoring
progress and resuming through any interruptions. Because NVD caps a single query on
the time window (not record count) and pagination handles count, a small recent
window returns the whole re-stamped catalog over a couple of hours of rate-limited
fetching.

This is HITL: a human picks the `since` date, kicks off the long sweep, and monitors
it. It runs in parallel with building silver/gold (slices 005–007) since bronze is
durable once landed.

See PRD sections **Solution → seize the mass-modification window**, **Further Notes →
Perishability** and **Why the mass-mod sweep works**.

## Acceptance criteria

- [ ] A `since` date just before the mass-modification timestamp is chosen and recorded.
- [ ] The modified-feed sweep runs to completion (resuming through any interruptions) and lands raw payloads for the near-complete catalog to bronze.
- [ ] Landed bronze includes raw CPE `criteria` strings (verifiable by inspecting sample payloads).
- [ ] The run is observable via the runs ledger (final status, pages, rows).
- [ ] The captured coverage is recorded so slice 008 validation knows what bronze contains.

## Blocked by

- Blocked by `issues/002-resumable-fault-tolerant-bronze-sweep.md`

(Recommend `issues/003-runs-ledger.md` first for observability, but not blocking.)

## Operational readiness (AFK glue — done)

This issue is "an operational run... not new code", but it assumed a launcher that did
not exist (`run_sweep` was a library function with no entrypoint, no logging setup, and
no ledger injection). That glue now exists so the HITL run is actually runnable and
observable:

- `src/bronze/run_bronze_sweep.py` + `src/bronze/__main__.py` — `python -m src.bronze`.
  Configures logging, constructs and injects a real `RunsLedger`, runs/resumes the
  sweep, and turns a tripped breaker into a clean non-zero "re-run to resume" exit
  (exit 2) instead of a stack trace.

**How the human runs this issue:**

1. Pick a `since` just before the mass-modification timestamp and record it here.
2. Start (and resume — same command) the modified-feed bootstrap:
   `python -m src.bronze --since <YYYY-MM-DD>`
3. Monitor at any time: `python -m src.bronze --status` (cursor position + last ledger run).
4. If it pauses (exit 2), just re-run the same `--since` command; the durable cursor
   resumes where it stopped.
5. AC #4 (ledger observability) and AC #5 (coverage recorded) are satisfied by the
   final ledger row (`status`, `pages`, `rows_in/written`), queryable for slice 008.

## Operational run — completed (HITL)

The bootstrap modified-feed sweep was run to completion. Evidence on disk:

- **`since` chosen and recorded (AC #1):** `--since 2026-06-10` (just before the
  mass-modification window). Durably recorded in the sweep cursor and the ledger
  `window_start` (`data/bronze/sweep_modified.cursor.json`, `runs` table).
- **Ran to completion, resuming through an interruption (AC #2):** the runs ledger
  shows a `failed` bronze_sweep run (circuit breaker tripped — "NVD persistently
  unavailable: 5 consecutive modified page failures at index 150000", 79 pages /
  158,000 rows), then — after re-running the same `--since` command — a `success`
  run covering the same window. The cursor's `chunk_end == window_end`, so the
  window is fully swept (no pending work).
- **Raw CPE `criteria` landed (AC #3):** spot-checked a landed payload
  (`date=2026-06-16`): `CVE-2012-10013` carries
  `cpe:2.3:a:kau-boys:backend_localization:*:*:*:*:*:wordpress:*:*`. Envelope shape
  is `{"cve": {...}}` — exactly what `silver.transform`/`silver.legacy_union` consume.
- **Observable via the ledger (AC #4):** final `success` row — `stage=bronze_sweep`,
  `feed=modified`, `pages=111`, `rows_in=221987`, `rows_written=221987`,
  window `2026-06-10 .. 2026-06-23`.
- **Coverage recorded for slice 008 (AC #5):** the success ledger row records
  **221,987** CVEs landed to bronze (427 part files across 12 day-partitions). This
  is the near-complete catalog; the remainder (legacy `cve_store` holds 342,061
  CVEs) is filled by issue 006's legacy→silver union — consistent with the
  "large but rarely literally 100%" premise.

All acceptance criteria met → moved to `issues/done/`.

## User stories addressed

- User story 4
