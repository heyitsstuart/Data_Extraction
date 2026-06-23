## Parent PRD

`issues/prd.md`

## What to build

Make pipeline state and history queryable instead of scattered across loose files.

Add an append-only runs ledger that records one row per stage run: run id, stage,
feed, window, pages, rows in, rows written, status, error, and start/end timestamps.
Wire the bronze sweep (slices 001/002) to write a ledger record for each run,
including failures with enough context to resume. The ledger is a queryable table
(DuckDB/SQLite) supporting freshness and coverage questions such as "when did the
last sweep/backfill run" and "dictionary coverage over time". The ledger database is
excluded from version control.

See PRD sections **Implementation Decisions → Module — runs ledger** and the
observability user stories.

## Acceptance criteria

- [x] Each stage run appends exactly one ledger record with the correct window, pages, rows in/out, status, and timing.
- [x] A failed run is recorded with enough context to resume, and the recorded cursor and ledger agree.
- [x] The ledger is queryable for freshness ("when did the last run happen") and coverage over time.
- [x] The bronze sweep writes to the ledger on both success and failure.
- [x] The ledger database file is added to `.gitignore`.

## Implementation note (done)

- `src/ledger/runs_ledger.py`: append-only DuckDB `runs` table, one row per stage run.
  `RunsLedger.run(...)` is a context manager that stamps timing, lets the stage
  accumulate pages/rows on a handle, and appends exactly one row — `success` on a clean
  exit or `failed` (with the exception text + partial progress) on raise, then re-raises.
  `record(...)` is the low-level append. Freshness via `last_run(stage=, feed=)`;
  coverage via `coverage_over_time(stage=, feed=)` (rows_written grouped by day).
- `src/bronze/sweep.run_sweep` now takes an injectable `ledger=`; when supplied the
  whole campaign is wrapped in one ledger run. The recorded window comes from the
  pinned cursor bounds, so a breaker-tripped `failed` row agrees with the durable
  cursor left for resume. Default `ledger=None` keeps existing behaviour unchanged.
- Config: `LEDGER_DB = data/runs_ledger.duckdb` (+ `.wal`) added to `.gitignore`.

### Note for next iteration
- Wiring is injection-only: no production sweep entrypoint exists yet, so nothing
  constructs a real `RunsLedger` in prod. When a bronze-bootstrap/steady-state runner
  lands (issues 004 / 009), pass `ledger=RunsLedger()` to start recording for real.
- Other stages (silver writer, gold build, dictionary harvest) should adopt
  `RunsLedger.run(...)` similarly as they are built; `coverage_over_time` already keys
  off a generic `stage`/`feed` to support the "dictionary coverage over time" story.

## Blocked by

- Blocked by `issues/002-resumable-fault-tolerant-bronze-sweep.md`

## User stories addressed

- User story 23
- User story 24
- User story 25
