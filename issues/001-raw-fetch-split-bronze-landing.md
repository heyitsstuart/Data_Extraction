## Parent PRD

`issues/prd.md`

## What to build

The foundation of the bronze tier: a thin end-to-end path that fetches raw NVD
pages and lands them verbatim on disk, with no transformation in the way.

Today the page iterator transforms each entry inline and discards the original
payload, so genuine raw capture is impossible. Split the transformation out so the
fetch layer yields **raw** NVD vulnerability envelopes per page, and add a bronze
landing step that appends those raw entries verbatim to compressed NDJSON,
partitioned by feed and date. Writes are atomic (temp-then-rename). For this slice a
minimal cursor is enough (full resumability/chunking/breaker come in slice 002).

The bronze raw data must be excluded from version control.

See PRD sections **Solution → Bronze**, **Implementation Decisions → Module — raw
fetch**, and **Module — bronze landing sink**.

## Acceptance criteria

- [ ] The page iterator yields raw NVD vulnerability envelopes as `(raw_entries, next_index, total)`; `_transform_cve` no longer runs inside the fetch path.
- [ ] A bronze landing step writes raw entries verbatim to compressed NDJSON, partitioned by feed (published/modified) and date.
- [ ] Landed raw payloads are byte-equivalent to what NVD returned (no transformation, cleaning, or field-dropping leaks into bronze).
- [ ] Bronze writes are atomic — an interrupted write never leaves a torn/half-written file.
- [ ] Pages are streamed to disk, not accumulated in memory for the whole window.
- [ ] Running a small window lands the expected raw NDJSON files on disk and is verifiable by inspection.
- [ ] `data/bronze/` is added to `.gitignore`.
- [ ] The existing per-request retry/backoff behavior is preserved (reused unchanged by the fetch path).

## Blocked by

None - can start immediately.

## User stories addressed

- User story 1
- User story 5
- User story 11
- User story 32
