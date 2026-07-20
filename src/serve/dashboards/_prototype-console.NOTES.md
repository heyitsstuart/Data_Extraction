# Prototype notes — security-ops console look

**Question** (issue #143, wayfinder map #141): what should the redesigned frontend look
like — concretely — as a security-ops console, across an overview dashboard and one
interactive page (CVE search + detail)?

**Artifact:** `_prototype-console.html` — three variants of the same console on one route,
switchable via `?variant=A|B|C`, the floating bottom bar, or ← / →. Throwaway.

```
python -m src.serve
http://127.0.0.1:8000/dashboards/_prototype-console.html?variant=A
                                                        ?variant=B
                                                        ?variant=C
       …&cve=CVE-2021-44228     # deep-link straight into a detail view
```

| Variant | Shell | Primary affordance | Detail opens as |
| --- | --- | --- | --- |
| **D — Workbench + stream queue** ★ | C's shell, 470px list, B's queue rows | List selection | Right pane (overview when nothing selected) |
| **A — Command deck** | Left rail nav, KPI strip, panel grid | Navigation | Right slide-over drawer |
| **B — Triage stream** | No nav, full-width, ticker strip | Search (the hero) | Inline accordion in the row |
| **C — Analyst workbench** | Top tabs, persistent split-pane | List selection | Right pane (overview when nothing selected) |

**D is the accepted design** and the file's default variant; A/B/C remain only as the
comparison record behind the switcher.

All three read the **real** JSON API on this origin (`/health`, `/stats/headline`,
`/aggregates/severity-trends`, `/kev/deadlines`, `/search`, `/cves/{id}`) over the published
snapshot. Read-only.

## Deliberate prototype constraints

- **No CDN, no DuckDB-WASM.** Charts are hand-rolled SVG. The production pages import
  ECharts + DuckDB-WASM from jsdelivr and render *nothing* when that fails — the reported
  bug (#142). A prototype that could fail the same way couldn't answer the look question.
  Every fetch failure here surfaces a visible red banner instead of a blank page.
- **Dark only.** "Dark-first" is the accepted direction; a light mode is a later decision.
- **Palette is not invented.** Colour roles are the repo's existing validated palette
  (`style.css` / dataviz reference instance). The dark ordinal severity ramp
  (`#184f95 → #b7d3f6`) and the blue/green categorical pair were **re-validated against this
  console's surface** (`#141414`) with the dataviz `validate_palette.js` — all checks pass.
  Severity marks use the ordinal blue ramp; status chips use the reserved status palette with
  a text label, never colour alone.

## Findings the prototype surfaced (data facts, not opinions)

1. **EPSS is a degenerate sort key for the KEV worklist.** 180 of 1,642 KEV CVEs sit at
   EPSS ≥ 0.995 (max 0.99999), so the top of an EPSS-ranked queue is one large tie rendering
   as an undifferentiated wall of `1.000`. The prototype tie-breaks on ransomware use → no
   patch ref → CVSS. The real ranking is a decision for the KEV-worklist ticket.
2. **"KEV overdue" is not an alarm — it's the baseline.** 1,637 of 1,642 KEV CVEs are past
   their CISA due date, because the due dates are historical. Rendered as a red KPI it cries
   wolf on every page load. Needs reframing (e.g. overdue *and* unpatched, or recently due).
3. **Unscored dominates recent months.** The severity-trend stack shows the grey unscored
   band as the largest cohort in recent months (80,800 of 349,051 catalog-wide) — NVD's
   scoring backlog is a headline finding, not a footnote. Keeping it visible is right;
   whether it stays grey-on-top is a layout decision.
4. **Signal chips lose discriminating power in a filtered queue** (visible in B): when the
   queue is KEV-only, every row wears `KEV` + `RANSOM` + `CRITICAL` and the red chips stop
   distinguishing anything. Chips should probably be relative to the current filter.
5. **`published_date` is not exposed by the API** — only `published_date_key` (YYYYMMDD int),
   so every consumer re-derives the date string. Worth fixing at the mart/API layer rather
   than in each page. *Resolved by #147:* `cve_catalog_mart` now carries a real DATE
   `published_date` beside the key, so `/cves`, `/cves/{id}` and `/search` all serve an ISO
   date string; this prototype's `keyToDate()` helper is gone.
6. **`/aggregates/vendors` returns all 120,763 rows** in one response. Fine for the
   prototype's charts; not fine for a hosted vendors page (feeds the heavy-mart fog).
   *Resolved by #151:* the endpoint is now a bounded server-side top-N (default 20,
   `?limit=`, capped at 200), and `vendors.html` consumes it via JSON — no DuckDB-WASM
   boot, no whole-mart response.

## Verdict — decided 2026-07-16

**Chosen: D — "Workbench + stream queue"** (the default variant), built as the merge the
user asked for: *"I like C most. I think it should adapt how informative variant B is —
B's known-exploit queue is displayed well with very good organisation and information. I
also think the severity score of those critical vulnerabilities should be shown somehow."*

- **Layout — C's shell.** Top tabs + persistent split-pane: filters/list left, detail right,
  overview in the right pane when nothing is selected. Selecting a CVE never loses your place
  in the list. A/B/C are kept in the file only as the comparison record.
- **Queue — B's organisation.** B's row information set (rank · CVE id · description ·
  signal chips · EPSS meter · severity) is adopted in two places: the overview's
  known-exploited queue uses B's **full-width** row verbatim; the left navigator folds the
  same information into **two lines** so nothing is truncated to uselessness. This forced the
  left pane from C's 380px to **470px** — the one real tension in the merge, resolved in
  favour of B's informativeness.
- **Severity — colour + label + number.** Every place severity appears now carries the CVSS
  base score beside the chip as a tabular number in text ink (`CRITICAL 9.8`), never a
  coloured numeral. Scores are always one decimal — a column mixing `10` and `9.8` breaks
  tabular alignment.
- **Palette — accepted unchanged.** The repo's existing validated roles, re-validated against
  the console surface `#141414`.
- **Density — accepted.** D is the densest of the four; no pushback.

### Carried into the redesign as requirements

1. Deep-linkable detail (`?cve=…`) — a hosted console needs shareable links.
2. Every failure mode shows a visible banner; no silent blank page, ever.
3. Charts must not depend on a CDN at render time.

Next: fold D into the real pages (rewrite properly — this was written under prototype
constraints: no tests, minimal error handling), then **delete this file plus
`_prototype-console.html`**.
