/* The Console tab's overview — the right pane when nothing is selected (issue 153).
 *
 * Three readings of the same snapshot, in the order an operator asks for them: how big is
 * the problem (the KPI row), which way is it moving (the severity trend), and what should
 * I do first (the KEV teaser). The shell owns everything around this — the tab bar, the
 * split pane, the list, the shared detail — so what lives here is only the overview's own
 * shape, and all of it is value-in / value-out: this module never touches the document.
 * The page mounts what it returns and hands the chart option to ECharts (index.html).
 *
 * The chart is a MULTI-LINE trend, deliberately not a stack (#148 finding 3): CVEs NVD has
 * not scored outnumber every scored band, so stacking buries the four that carry meaning
 * under the one that carries none. Unscored gets its own line, labelled "Unscored by NVD"
 * — it is a coverage gap, not a severity — and the neutral (never a series hue) that the
 * palette reserves for absence.
 */

import { esc, SEVERITIES } from "../common.js";
import { cveListHTML, cveWideRowHTML, num, pct } from "./shell.js";

/* The trend's series, in reading order: the severity ramp from most to least severe, then
 * the labelled absence. `key` is the palette role and the mart's own value ("Unscored"
 * standing for SQL NULL); `name` is what a reader sees. */
export const TREND_SERIES = [
  ...SEVERITIES.map((s) => ({ key: s, name: s[0] + s.slice(1).toLowerCase() })),
  { key: "Unscored", name: "Unscored by NVD" },
];

/* How much history the overview's trend shows. Five years is long enough for a direction
 * to be visible and short enough that a month is still a readable tick; the whole series
 * back to 1999 lives on the Analytics tab (#157), which has the width for it. */
const TREND_MONTHS = 60;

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
    { label: "Critical", value: num(stats.critical_count), hint: "headline severity" },
    { label: "High", value: num(stats.high_count), hint: "headline severity" },
    { label: "Unscored", value: num(stats.unscored_count), hint: "no headline CVSS" },
    { label: "Known exploited", value: num(stats.kev_count), hint: "CISA KEV" },
    // The label owns the proxy: this counts KEV CVEs with no patch *reference*, which is
    // evidence of a patch rather than a patch. Overdue is not here at all — it is true of
    // 99.6% of the KEV catalog, so as a headline it cries wolf (issue 146).
    { label: "KEV, no patch ref", value: num(stats.kev_unpatched_count),
      hint: "the movable backlog" },
    { label: "Patch-reference share", value: pct(stats.patch_reference_share),
      hint: "of all CVEs" },
    { label: "Scored coverage", value: pct(stats.scored_coverage_share),
      hint: "have a headline score" },
  ];
}

/** The trend's backlog callout: what the "Unscored by NVD" line actually means. */
export function unscoredNote(stats) {
  if (!stats || !stats.total_cves || stats.unscored_count === null ||
      stats.unscored_count === undefined) {
    return "";
  }
  const share = pct(stats.unscored_count / stats.total_cves);
  return `${share} of the catalog (${num(stats.unscored_count)} CVEs) carries no NVD ` +
    `CVSS score. That line is a coverage backlog, not a low-severity one — a CVE may ` +
    `still carry a vendor's own score the pipeline does not ingest.`;
}

/**
 * Fold `severity_trends_mart` rows into one line per severity over the trailing months.
 *
 * A (month, severity) pair the mart does not carry is a real zero — the mart groups
 * observed CVEs, so its absence means none were published — which is why the gaps are
 * filled rather than left null: a line that skips a month would read as missing data.
 *
 * @returns {{labels: string[], series: {key: string, name: string, data: number[]}[]}}
 */
export function trendSeries(rows, { months = TREND_MONTHS } = {}) {
  const label = (row) => `${row.year}-${String(row.month).padStart(2, "0")}`;
  const labels = [...new Set((rows ?? []).map(label))].sort().slice(-months);
  const shown = new Set(labels);
  const counts = new Map();          // "YYYY-MM|KEY" -> count
  for (const row of rows ?? []) {
    if (!shown.has(label(row))) continue;
    // SQL NULL is the unscored cohort; it is a value here, not a missing row.
    counts.set(`${label(row)}|${row.base_severity ?? "Unscored"}`, row.cve_count ?? 0);
  }
  return {
    labels,
    series: TREND_SERIES.map(({ key, name }) => ({
      key, name, data: labels.map((l) => counts.get(`${l}|${key}`) ?? 0),
    })),
  };
}

/**
 * The ECharts option for that trend.
 *
 * Colour comes in as a parameter (the page reads it off the stylesheet's custom properties
 * through common.js's palette()) so this module states the chart's *shape* and never
 * invents a hue. Identity is carried three ways over and above colour, because the ordinal
 * severity ramp's adjacent steps are close by construction: the legend, an end label on
 * each line, and the axis tooltip that names every series at the hovered month. The page
 * additionally ships the <details> data table, the always-available non-colour reading.
 */
export function trendOption(trend, { base = {}, colors = {}, ink = {} } = {}) {
  return {
    ...base,
    color: trend.series.map((s) => colors[s.key]),
    // Room on the right for the end labels, which sit outside the plot.
    grid: { ...base.grid, right: 108 },
    legend: { ...base.legend, data: trend.series.map((s) => s.name) },
    xAxis: { ...base.xAxis, type: "category", data: trend.labels, boundaryGap: false },
    yAxis: { ...base.yAxis, type: "value", name: "CVEs published", nameTextStyle: { color: ink.muted } },
    series: trend.series.map((s) => ({
      name: s.name,
      type: "line",
      data: s.data,
      // Not stacked: the four scored bands are read against each other, not summed with a
      // cohort that has no score to sum (#148 finding 3).
      showSymbol: false,
      symbol: "circle",
      symbolSize: 8,
      lineStyle: { width: 2 },
      emphasis: { focus: "series" },
      // Text wears text ink, never the series colour — the line beside it carries identity.
      endLabel: { show: true, formatter: "{a}", color: ink.secondary, fontSize: 11 },
      labelLayout: { moveOverlap: "shiftY" },
    })),
  };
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

const panel = (title, sub, body) =>
  `<div class="cpanel"><h2>${esc(title)}</h2>` +
  (sub ? `<p class="sub">${esc(sub)}</p>` : "") + body + `</div>`;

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
  const pending = (what, name) => failed[name]
    ? `<div class="empty">${esc(what)} could not be loaded — see the banner above.</div>`
    : `<div class="spinner">Loading ${esc(what)}…</div>`;

  const unscored = unscoredNote(stats);
  const tiles = stats
    ? `<div class="kpis">` + kpiTiles(stats).map((t) =>
        `<div class="tile"><div class="k">${esc(t.label)}</div>` +
        `<div class="v num">${esc(t.value)}</div>` +
        (t.hint ? `<div class="hint">${esc(t.hint)}</div>` : "") + `</div>`).join("") +
      `</div>` + (unscored ? `<p class="callout">${esc(unscored)}</p>` : "")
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

  return panel("Catalog", "Every CVE in the published snapshot.", tiles) +
    panel("Severity trend",
          `CVEs published per month by headline severity, last ${TREND_MONTHS} months.`,
          chart) +
    panel("Most dangerous known-exploited CVEs",
          "Ransomware use first, then EPSS band, then CVSS base score.", teaser);
}
