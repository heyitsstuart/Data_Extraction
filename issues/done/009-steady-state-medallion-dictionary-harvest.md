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

- [x] A normal incremental run lands bronze, derives silver with bounded per-partition writes, and rebuilds gold, in sequence. — `src/pipeline/steady_state.py::run_steady_state` (bronze sweep -> `build_silver_from_bronze(since=last_run)` -> `run_from_silver(db_path=live)`); silver writes touch only the affected month partitions (`write_silver`) and reads only `since`-recent bronze partitions.
- [x] The CPE dictionary harvest is driven off silver `criteria` with no CVE re-fetch. — `src/silver/harvest_dictionary.py::read_silver_criteria` (`SELECT DISTINCT criteria` over the silver `cpe_match` Parquet); no CVE API client is imported.
- [x] The harvest skips names already in the dictionary and is resumable (re-running continues with the remainder). — candidates exclude names already in the silver dictionary Parquet; titles persist per batch, so a re-run continues with the remainder.
- [x] Each stage of an incremental run records to the runs ledger. — `bronze_sweep` (per feed), `silver_from_bronze`, and `gold_load` rows, all via one shared ledger threaded through the cycle.
- [x] The steady-state flow is the default operating mode (the legacy JSON-store path is no longer used). — `python -m src.pipeline` runs the steady-state cycle; `python -m src.load` defaults to silver -> live (`--legacy` is the retired JSON path); CONTEXT.md updated.

## Blocked by

- Blocked by `issues/008-migration-validation-strangler-cutover.md`

## User stories addressed

- User story 28
- User story 29
