## Parent PRD

`issues/prd.md`

## What to build

Make the medallion flow the permanent operating mode and complete the dictionary
harvest cheaply.

Wire the normal incremental pipeline to run bronze → silver → gold on its regular
schedule: each run lands raw to bronze, derives silver (bounded partition writes), and
rebuilds gold. Re-drive the CPE dictionary title harvest off silver's `criteria`
column — no CVE re-fetch — so completing the dictionary becomes a cheap, incremental,
resumable job that skips names already known. Each stage records to the runs ledger.

See PRD sections **Solution → steady state**, **Implementation Decisions** (steady-
state), and user stories 28–29. Note: running the harvest to *full* coverage is
ongoing operational work, not a completion gate for this slice.

## Acceptance criteria

- [ ] A normal incremental run lands bronze, derives silver with bounded per-partition writes, and rebuilds gold, in sequence.
- [ ] The CPE dictionary harvest is driven off silver `criteria` with no CVE re-fetch.
- [ ] The harvest skips names already in the dictionary and is resumable (re-running continues with the remainder).
- [ ] Each stage of an incremental run records to the runs ledger.
- [ ] The steady-state flow is the default operating mode (the legacy JSON-store path is no longer used).

## Blocked by

- Blocked by `issues/008-migration-validation-strangler-cutover.md`

## User stories addressed

- User story 28
- User story 29
