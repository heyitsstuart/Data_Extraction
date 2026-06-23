## Parent PRD

`issues/prd.md`

## What to build

Turn landed bronze into the typed silver tier.

Build a pure bronze→silver transform that maps a raw payload into typed record sets —
cve, cpe_match (including the preserved raw `criteria` plus the normalized identity
fields and version windows), cvss (one per version × scorer), reference
(url/source/tags), and cwe (id/type) — deterministically and without side effects.
Build a silver writer that upserts a batch of these rows into month-partitioned
Parquet, rewriting only the affected partition, deduplicating by natural key and
keeping the newer `last_modified` (mirroring today's replace-if-newer store
semantics). Malformed records are quarantined to a rejects dataset at this boundary
rather than failing the batch. The silver Parquet output is excluded from version
control.

See PRD sections **Solution → Silver**, **Implementation Decisions → Module —
bronze→silver transform** and **Module — silver writer**, and the data-quality gate.

## Acceptance criteria

- [x] A pure transform maps raw payloads to typed cve/cpe_match/cvss/reference/cwe rows with no side effects.
- [x] `criteria` is preserved on cpe_match alongside the normalized identity fields and version windows.
- [x] Multi-version/multi-scorer CVSS expands to the expected one-row-per-version×scorer shape; references and CWEs explode correctly.
- [x] Silver is written as month-partitioned Parquet; an update rewrites only the affected partition, not the whole dataset.
- [x] Upsert deduplicates by natural key and retains the newer `last_modified` (replace-if-newer).
- [x] Malformed records are quarantined to a rejects dataset; a single bad record does not block an otherwise-good batch.
- [x] `data/silver/` is added to `.gitignore`.

## Implementation note (done)

Two slices:
- `src/silver/transform.py` (slice 1): pure `transform_payload` / `transform_batch`
  composing the existing extractors (`_transform_cve`, `extract_cpes` +
  `normalize_cpe_string`, `extract_cvss`) so silver mirrors store semantics. Every
  row stamped with `month` (published `YYYY-MM`/`unknown`). Malformed payloads raise
  `MalformedPayload` and are quarantined by `transform_batch`.
- `src/silver/writer.py` (slice 2): `write_silver` upserts into
  `data/silver/<table>/month=YYYY-MM/data.parquet` via DuckDB (no pyarrow). A CVE's
  published month is stable, so per affected month it computes the winning cve_ids
  once (new or newer `last_modified`; ties keep stored) and replaces those CVEs'
  rows wholesale across all five tables — deduped by cve_id, only-affected-partition
  rewrite, atomic temp+rename. `write_rejects` appends quarantined payloads to an
  append-only `_rejects` NDJSON dataset. `SILVER_DIR` added; `data/silver/` ignored.

### Note for next iteration
- The bronze→silver *runner* (read landed bronze NDJSON, batch through transform +
  writer, record to the runs ledger) is not built here — that's the wiring for
  issue 006/008. The two libraries are ready to be driven by it.
- `month` lives in both the row body and the partition path (redundant but harmless);
  gold can read either. Revisit if storage matters.

## Blocked by

- Blocked by `issues/001-raw-fetch-split-bronze-landing.md`

## User stories addressed

- User story 2
- User story 14
- User story 15
- User story 16
- User story 26
