## Parent PRD

`issues/prd.md`

## What to build

Enrich products with human-readable titles and deprecation status from the NVD CPE
dictionary, and build the vendor-risk mart on top.

See the PRD `cpe_dim` definition, the "CPE dictionary client" module, and the
"Further Notes" on the harvest being slow-changing, persisted reference data.
End-to-end: a new CPE dictionary client harvests `{cpe_name → title, deprecated}` from
the NVD CPE API (reusing the existing retry/backoff behavior) and persists it to a
dictionary store with its own JSON schema; `cpe_dim` gains `cpe_title` and
`is_deprecated` by joining the dictionary at load time; and `mart_vendor_risk` is added.
The warehouse load stays decoupled — it reads the persisted dictionary store, it does
not call the API.

**HITL:** before implementation, settle the harvest strategy — full-dictionary harvest
vs. only the CPE names referenced by stored CVEs, the refresh cadence, and API-key
handling.

## Decisions (settled 2026-06-06)

- **Harvest scope:** referenced-only — harvest titles/deprecation only for CPE names
  already referenced by stored CVEs (the pipeline has the raw `criteria` strings at
  ingest time). Never the full ~1.3M-entry NVD dictionary.
- **Refresh cadence:** pipeline-triggered — each ingest run looks up the CPE names it
  has not harvested before and upserts them. Slow-changing reference data: a known
  name is never re-queried. Best-effort, so a dictionary API failure never fails the
  core ingest. The warehouse load only *reads* the persisted store (no API calls).
- **API key:** optional `NVD_API_KEY` from `.env`, reusing the existing CVE-feed key —
  the **same key works for the NVD CPE endpoint** (`/cpes/2.0`) as for `/cves/2.0`
  (one key, one shared rate limit). Unkeyed fallback when absent.

## Acceptance criteria

- [ ] The harvest strategy (full vs. referenced-only, refresh cadence, API key) is decided and recorded.
- [ ] The CPE dictionary client harvests `{cpe_name → title, deprecated}` from the NVD CPE API and reuses the existing retry/backoff behavior.
- [ ] The dictionary is persisted to its own store with a JSON schema; validation passes before write.
- [ ] `cpe_dim` gains `cpe_title` and `is_deprecated`, joined from the dictionary store at load time.
- [ ] The warehouse load makes no API calls (reads the persisted dictionary only).
- [ ] `mart_vendor_risk` returns vendor/product risk rows (richer when version ranges from `004` are present).
- [ ] Tests cover the dictionary client with mocked HTTP (parsing + retry/backoff) and the warehouse (`cpe_dim` enrichment, mart shape).

## Blocked by

- Blocked by `issues/001-star-skeleton-naming-marts-harness.md`
- Synergy with `issues/004-cpe-version-ranges-end-to-end.md` (richer `mart_vendor_risk`), not a hard blocker.

## User stories addressed

Reference by number from the parent PRD:

- User story 14
- User story 15
- User story 23
- User story 29
