## Parent PRD

`issues/prd.md`

## What to build

Execute the perishable, one-time bronze bootstrap: a backward-dated **modified-feed**
sweep that captures near-complete historical raw payloads (including the CPE
`criteria` strings) while NVD's mass-modification window is open.

This is an operational run of the resumable sweep (slice 002), not new code. Choose a
`since` set just before the mass-modification timestamp so the modified feed re-emits
the re-stamped catalog, then run the sweep to land it all to bronze, monitoring
progress and resuming through any interruptions. Because NVD caps a single query on
the time window (not record count) and pagination handles count, a small recent
window returns the whole re-stamped catalog over a couple of hours of rate-limited
fetching.

This is HITL: a human picks the `since` date, kicks off the long sweep, and monitors
it. It runs in parallel with building silver/gold (slices 005–007) since bronze is
durable once landed.

See PRD sections **Solution → seize the mass-modification window**, **Further Notes →
Perishability** and **Why the mass-mod sweep works**.

## Acceptance criteria

- [ ] A `since` date just before the mass-modification timestamp is chosen and recorded.
- [ ] The modified-feed sweep runs to completion (resuming through any interruptions) and lands raw payloads for the near-complete catalog to bronze.
- [ ] Landed bronze includes raw CPE `criteria` strings (verifiable by inspecting sample payloads).
- [ ] The run is observable via the runs ledger (final status, pages, rows).
- [ ] The captured coverage is recorded so slice 008 validation knows what bronze contains.

## Blocked by

- Blocked by `issues/002-resumable-fault-tolerant-bronze-sweep.md`

(Recommend `issues/003-runs-ledger.md` first for observability, but not blocking.)

## User stories addressed

- User story 4
