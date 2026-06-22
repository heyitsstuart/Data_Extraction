## Parent PRD

`issues/prd.md`

## What to build

Harden the bronze landing from slice 001 into a sweep that survives the realities of
a large, rate-limited, 503-prone extraction: it resumes exactly where it stopped and
never loses or skips landed data.

Add a resumable sweep controller that splits the requested window into chunks no
larger than NVD's 120-day cap, pages each chunk with a pinned end bound, and persists
a durable cursor that advances **only after** each batch of raw pages is safely
written to bronze. Transient failures (429, 5xx, connection resets, timeouts) are
retried with capped exponential backoff, jitter, and respect for `Retry-After`. A
circuit breaker stops the sweep cleanly when NVD is persistently down, preserving all
progress. Re-landing an overlapping page on resume is idempotent.

See PRD sections **Solution → bronze sweep**, **Implementation Decisions → Module —
resumable sweep controller**, and the resumability/retry user stories.

## Acceptance criteria

- [x] The window is split into chunks ≤120 days; an oversized historical window is never rejected outright.
- [x] The durable cursor advances and persists only after a batch's raw pages are durably written; a crash mid-batch resumes at the last persisted position.
- [x] An interrupted sweep resumes from its cursor and lands only the remaining pages (no restart from zero).
- [x] Storms of 429/503/connection-reset responses are retried and the sweep eventually lands all pages.
- [x] A persistent NVD outage trips the circuit breaker, the sweep stops cleanly, and all progress is preserved for a later resume.
- [x] Re-landing an overlapping page (after a partial batch) is idempotent — no duplication or corruption downstream.
- [x] The end bound is pinned across resumes so `startIndex` paging stays stable.

## Blocked by

- Blocked by `issues/001-raw-fetch-split-bronze-landing.md`

## User stories addressed

- User story 6
- User story 7
- User story 8
- User story 9
- User story 10
- User story 13
- User story 31
