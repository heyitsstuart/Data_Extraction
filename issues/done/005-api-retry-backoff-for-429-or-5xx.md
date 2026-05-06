## Parent PRD

`issues/prd.md`

## What to build

Add robust retry logic to the NVD fetch functions to handle rate‑limit (`429`) and transient server errors (`5xx`). The implementation must:
- Retry on status codes: `429`, `500`, `502`, `503`, `504`
- Use exponential back‑off with jitter (e.g., 1 s → 2 s → 4 s → 8 s …)
- Respect the default retry count (max 5 attempts)
- Fail fast on non‑retryable `4xx` (except `429`) and on `4xx`/`5xx` after retry limit exhausted
- Preserve rate‑limit header (`Retry-After`) if present
- Be unit‑testable (able to inject a mock response for retries)

This slice focuses only on the API call layer; it does not yet include integration with the merge or push steps.

## Acceptance criteria

- [ ] `fetch_published_cves(last_run)` and `fetch_modified_cves(last_run)` invoke retry wrapper around the `requests.get` call.
- [ ] Back‑off schedule: 1 s → 2 s → 4 s → 8 s → 16 s (max attempts = 5).
- [ ] When `Retry-After` response header is provided, use its value instead of exponential delay.
- [ ] Non‑retryable errors (e.g., `401`, `403`) abort the pipeline immediately.
- [ ] After max retries, log a detailed error and exit with non‑zero status.
- [ ] All of the above is covered by unit tests with mocked HTTP responses.

## Blocked by

None – can start immediately

## User stories addressed

- User story 7
- User story 10