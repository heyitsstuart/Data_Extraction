## Parent PRD

`issues/prd.md` — *KEV + EPSS + CWE Enrichment and Three Frontend-Driving Marts*

## What to build

`remediation_mart` — the patch-backlog-over-time mart that serves vulnerability management
and GRC/risk. A thin projection off `cve_fact` + `date_dim`.

Grain **per `(published month × severity × has_patch_ref × has_vendor_advisory)`** with
volume + avg severity, **plus a KEV-overdue cohort** measure (in KEV, `kev_due_date` past,
no patch reference) to size the urgent regulatory-deadline backlog. NULL-signal rows kept.
See PRD *Solution → Three new marts* and *Implementation Decisions → Marts*.

## Acceptance criteria

- [ ] `remediation_mart` built in `marts.sql` at grain `(published month × severity × has_patch_ref × has_vendor_advisory)` and registered in `MART_VIEWS`.
- [ ] Carries volume + avg severity per cohort, plus a KEV-overdue measure (in KEV, past `kev_due_date`, no patch reference).
- [ ] NULL-severity / non-KEV rows are kept (coverage gaps visible); built within the single warehouse-rebuild transaction.
- [ ] Tests: cohort grain and the KEV-overdue measure asserted in DuckDB `:memory:`, including a CVE past due with no patch (counts) and one with a patch (excluded).
- [ ] `data/data_validation.sql` updated: DESCRIBE + COUNT + sample blocks for `remediation_mart`.

## Operational note

The CPE dictionary harvest may be running in the background; a full gold rebuild to
build/validate this mart is safe alongside it (independent silver datasets, atomic
writes). Do not pause the harvest.

## Blocked by

- Blocked by `issues/001-cisa-kev-end-to-end.md` (KEV signals + `kev_due_date` on `cve_fact`)

## User stories addressed

- User story 3 (overdue known-exploited, no-patch backlog cohort)
- User story 13 (patch backlog over time by severity)
- User story 14 (overdue-known-exploited cohort trended monthly)
