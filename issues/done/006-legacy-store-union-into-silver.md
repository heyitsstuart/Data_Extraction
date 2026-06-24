## Parent PRD

`issues/prd.md`

## What to build

Guarantee complete silver coverage by filling the gaps the mass-mod sweep does not
touch.

A mass modification is large but rarely literally 100%. Any CVE the modified-feed
bootstrap (slice 004) did not capture is already present in the existing JSON stores
from the prior month of running. Union those CVEs into silver (transformed to the
same typed shape), so silver coverage is complete. These rows lack `criteria`
initially — that is expected; they are completed later by ordinary harvest. The union
must not duplicate CVEs already present in silver from bronze.

See PRD sections **Solution → fill the remainder from existing stores** and
**Implementation Decisions → Bronze bootstrap strategy**.

## Acceptance criteria

- [ ] CVEs present in the legacy JSON stores but absent from bronze-derived silver are added to silver in the same typed shape.
- [ ] The union does not duplicate CVEs already present in silver (dedupe by natural key, newer wins).
- [ ] Rows sourced from the legacy stores have null `criteria`, and this is acknowledged/recorded as expected for later harvest.
- [ ] After the union, silver coverage matches the full set of CVEs known across bronze + legacy stores.

## Blocked by

- Blocked by `issues/005-bronze-to-silver-transform-writer.md`

## User stories addressed

- User story 17

## What was built (AFK — code + tests + entrypoint)

The union capability is implemented and tested; the multi-GB operational run against the
full legacy stores is the remaining step (see below).

- `src/silver/legacy_union.py`:
  - `transform_legacy_records(cves, cpes, cvss)` — pure map of the already-transformed
    legacy store records into the typed `SilverRecords`. Unlike `transform_payload` (raw
    envelope), the legacy stores are the gold-loader shape, so this is a near-direct
    rename with two deliberate differences: legacy `cpe_match` rows have **null
    `criteria`** (only bronze captures it — AC #3), and every child row is stamped with
    its parent CVE's published `month`.
  - `union_legacy_into_silver(*, backend, silver_root, ledger=None)` — loads the three
    legacy stores via a `StoreBackend`, transforms, and upserts through the existing
    `silver.writer.write_silver`, which already dedupes by `cve_id` and applies
    replace-if-newer across all five tables. So a CVE already in silver from bronze is
    not duplicated (AC #2), and because bronze's re-stamped `last_modified` is newer it
    wins — preserving its `criteria` rather than being clobbered by the legacy null.
    Records one run to the ledger (stage `silver_legacy_union`).
  - `main()` / `src/silver/__main__.py` — `python -m src.silver` operational entrypoint,
    wiring a real `FilesystemBackend(data/processed)` + `RunsLedger`.
- tests (`tests/test_silver_legacy_union.py`, 12): core cve rename + month stamping,
  cpe_match null-criteria + identity/version window, cvss + reference/cwe explosion,
  unknown-month fallback, purity, and end-to-end through real Parquet — absent CVE added
  (AC #1), no-dup + newer-bronze-wins + criteria preserved (AC #2/#4), legacy null
  criteria persisted (AC #3), ledger success row, and CLI wiring. 203 passed.

Key decisions: delegate dedupe/replace-if-newer to the tested `write_silver` rather than
re-derive it (the writer is order-independent — newer always wins — so legacy may be
unioned before or after bronze with the same final state); `criteria=None` for legacy
rows is recorded as expected (AC #3), completed later by harvest (issue 009).

**Remaining (operational run):** execute the union against the real stores once silver is
populated from bronze: `python -m src.silver`. It is order-independent w.r.t. the
bronze->silver load, so it can run before or after. Left OPEN until that run lands and
AC #4 (coverage = bronze ∪ legacy) is observed via the ledger row.

Note (for issue 007): the silver `cve` schema has no `first_ingested` column, so the
legacy `first_ingested` is dropped here — the gold-from-silver build will need to source
that date-role differently than today's gold-from-JSON build.
