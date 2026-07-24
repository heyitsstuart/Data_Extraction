/* The Console tab's overview — the right pane when nothing is selected (issue 153).
 *
 * Three readings of the same snapshot, in the order an operator asks for them: how big is
 * the problem (the KPI row), which way is it moving (the severity trend), and what should
 * I do first (the KEV teaser). The shell owns everything around this — the tab bar, the
 * split pane, the list, the shared detail — so what lives here is only the overview's own
 * shape, and all of it is value-in / value-out: this module never touches the document.
 * The page mounts what it returns and hands the chart option to ECharts (index.html).
 *
 * The severity trend it shows is the shell's (#157 gave Analytics the same chart at
 * document width, so its rules moved there); what belongs to this pane is only how much
 * history half a split pane is worth showing.
 */

import { esc } from "../common.js";
import { cveListHTML, cveWideRowHTML, kpiRowHTML, panelHTML, pendingHTML, num, pct,
         unscoredNote } from "./shell.js";

/* How much history the overview's trend shows. Five years is long enough for a direction
 * to be visible and short enough that a month is still a readable tick; the whole series
 * back to 1999 lives on the Analytics tab (#157), which has the width for it. */
export const TREND_MONTHS = 60;

/* The KPI row (issue 146: the unpatched-KEV backlog headlines, not overdue).
 *
 * Every tile is a count or a share the snapshot actually holds — nothing is derived here
 * that the mart does not already state — and a measure the mart left NULL prints as an em
 * dash through num()/pct() rather than as a zero.
 */
export function kpiTiles(stats) {
  if (!stats) return [];
  return [
    { label: "Total CVEs", value: num(stats.total_cves) },
    // "NVD headline", not just "headline": these counts are why Critical reads 30,530 and
    // not the ~39,300 a severity filter now returns, and the label owns that difference.
    { label: "Critical", value: num(stats.critical_count), hint: "NVD headline severity" },
    { label: "High", value: num(stats.high_count), hint: "NVD headline severity" },
    // The three tiles below are ONE statement split into its parts, and they reconcile:
    // unscored_count = secondary_only_count + no_score_anywhere_count. A bare "Unscored"
    // was the exact ambiguity issue 158 exists to remove — it read as "no risk information
    // exists" when for 97.5% of the cohort someone had in fact scored the CVE. Naming the
    // gap as NVD's, then showing who covered it and what nobody covered, is the whole point.
    { label: "Unscored by NVD", value: num(stats.unscored_count),
      hint: "no NVD CVSS score" },
    { label: "CNA or vendor scored", value: num(stats.secondary_only_count),
      hint: "of those, rated elsewhere" },
    { label: "No score anywhere", value: num(stats.no_score_anywhere_count),
      hint: "not even a CNA's" },
    { label: "Known exploited", value: num(stats.kev_count), hint: "CISA KEV" },
    // The label owns the proxy: this counts KEV CVEs with no patch *reference*, which is
    // evidence of a patch rather than a patch. Overdue is not here at all — it is true of
    // 99.6% of the KEV catalog, so as a headline it cries wolf (issue 146).
    { label: "KEV, no patch ref", value: num(stats.kev_unpatched_count),
      hint: "the movable backlog" },
    { label: "Patch-reference share", value: pct(stats.patch_reference_share),
      hint: "of all CVEs" },
    // Named for whose coverage it measures. It is NVD's assessment backlog, not the share
    // of CVEs with a score — 76% here sits beside a catalog that is ~99% scored by someone.
    { label: "NVD score coverage", value: pct(stats.scored_coverage_share),
      hint: "have an NVD headline" },
  ];
}

/** What the feed is not showing, stated rather than silently dropped (issue 144). */
export function anomalyNote(anomalyDays) {
  if (!anomalyDays?.length) return "";
  const total = anomalyDays.reduce((sum, d) => sum + (d.modified_count ?? 0), 0);
  const days = anomalyDays.map((d) => d.day).join(", ");
  return `${anomalyDays.length} mass-modification ` +
    `${anomalyDays.length === 1 ? "day is" : "days are"} suppressed from this strand ` +
    `(${num(total)} CVEs re-stamped on ${days}). They remain in search, the KEV worklist ` +
    `and their own detail pages.`;
}

/**
 * The whole idle pane.
 *
 * Takes what has arrived so far and says so where something has not: the overview paints
 * as soon as the shell shows it and fills in as the three calls land, rather than holding
 * the pane blank until the slowest one returns. A call that FAILS does not land here at
 * all — it raises the shared banner (map requirement 2) and leaves its panel saying it is
 * unavailable, never an empty box that reads as "no data".
 */
export function overviewHTML({ stats = null, kev = null, trend = null, failed = {} } = {}) {
  const pending = (what, name) => pendingHTML(what, failed[name]);

  const unscored = unscoredNote(stats);
  const tiles = stats
    ? kpiRowHTML(kpiTiles(stats)) +
      (unscored ? `<p class="callout">${esc(unscored)}</p>` : "")
    : pending("the catalog KPIs", "stats");

  // The chart's container is emitted only once there is something to draw: ECharts
  // initialises against a live element, so the page paints the chart into this after the
  // pane is in the document — and an empty 300px box would otherwise read as "no data".
  const chart = trend
    ? `<div class="chart" id="sev-chart"></div><div id="sev-table"></div>`
    : pending("the severity trend", "trend");

  // The teaser's own list header, not just its rows: the chips a five-row KEV list demotes
  // are almost all of them (every row is KEV, most are ransomware), and dropping the header
  // would delete that statement rather than relocate it (#148 finding 4).
  const list = kev
    ? cveListHTML(kev, { row: cveWideRowHTML, empty: "No KEV CVEs in this snapshot." })
    : null;
  // The rows carry role="option", so they need their listbox: the shell's row components
  // are selectable options wherever they appear, and an option outside a listbox is an
  // orphan to a screen reader.
  const teaser = list
    ? `<div class="lhead">${list.header}</div>` +
      `<div role="listbox" aria-label="Most dangerous known-exploited CVEs">` +
      list.list + `</div>` +
      `<p class="more"><a href="kev.html">Open the KEV worklist →</a></p>`
    : pending("the KEV teaser", "kev");

  return panelHTML("Catalog", "Every CVE in the published snapshot.", tiles) +
    panelHTML("Severity trend",
          `CVEs published per month by headline severity, last ${TREND_MONTHS} months.`,
          chart) +
    panelHTML("Most dangerous known-exploited CVEs",
          "Ransomware use first, then EPSS band, then CVSS base score.", teaser);
}
