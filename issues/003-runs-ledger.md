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

- [ ] Each stage run appends exactly one ledger record with the correct window, pages, rows in/out, status, and timing.
- [ ] A failed run is recorded with enough context to resume, and the recorded cursor and ledger agree.
- [ ] The ledger is queryable for freshness ("when did the last run happen") and coverage over time.
- [ ] The bronze sweep writes to the ledger on both success and failure.
- [ ] The ledger database file is added to `.gitignore`.

## Blocked by

- Blocked by `issues/002-resumable-fault-tolerant-bronze-sweep.md`

## User stories addressed

- User story 23
- User story 24
- User story 25
