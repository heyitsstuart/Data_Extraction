/* The Analytics tab's own rules (issue 157, page inventory #148).
 *
 * Archetype B — a full-width document — and the tab that draws. Its sibling document
 * (Methodology, #156) states numbers in tables; this one is where a reading is a shape.
 * It folds the three retired charting dashboards into one page, plus the two readings the
 * earlier tabs carried here rather than dropped:
 *
 *   severity trend        severity-trends.html    the whole series, at document width
 *   Top-25 weaknesses     weaknesses.html         one publication year at a time
 *   Top-20 products       vendors.html            the bounded top-N endpoint (#151)
 *   patch availability    remediation.html        left by the KEV worklist (#154)
 *   attack vectors        methodology.html        left by the Methodology tab (#156)
 *
 * Three of those five are the same object — a ranked horizontal bar chart over a mart
 * rollup — so they share ONE option builder and differ only in the fold that feeds it.
 * A ranking's rules (what a bar is called, what its tooltip says, which cohort is an
 * absence rather than a category) live in that fold; the chart's shape exists once.
 *
 * Two standing rules of this console show up repeatedly here:
 *
 *   an absence is labelled and wears the neutral, never a series hue — the unscored
 *   severity line, the attack-vector cohort with no Primary CVSS, and a patch flag
 *   nobody recorded are all coverage gaps rather than values;
 *
 *   a flag the API did not send is UNKNOWN, not false — so a share is measured over the
 *   rows whose flag is actually known, and the rest are counted in the volume and
 *   excluded from the claim.
 *
 * Colour always arrives as a parameter (the page reads it off the stylesheet's custom
 * properties through common.js's palette()), so no hue is invented here. All value-in /
 * value-out — the page (analytics.html) does the fetching, the DOM writes and the
 * ECharts init.
 */

import { esc } from "../common.js";
import { panelHTML, pendingHTML, num, pct, unscoredNote } from "./shell.js";

/* ------------------------------------------------------------------ the year the CWE cut
 *
 * The Top-25 is defined per publication year, so the tab needs the years to offer. They
 * come off the severity-trend rows this page already fetched — severity_trends_mart is one
 * row per (year, month, severity), so it carries every publication year in the snapshot —
 * rather than off a second call for a list the page is already holding.
 */

/** Every publication year in the trend rows, newest first. */
export function trendYears(rows) {
  return [...new Set((rows ?? []).map((row) => row.year))]
    .filter((year) => year !== null && year !== undefined)
    .sort((a, b) => b - a);
}

/**
 * Whether the ranked year is still accumulating, said in the snapshot's own frame.
 *
 * The trap a per-year Top-25 sets is that its newest year is ranked against full years
 * everywhere else on the page. What decides it is the newest CVE the SNAPSHOT carries —
 * the manifest's own `max_published_date` — never the reader's clock, which says nothing
 * about this data. A snapshot that publishes no such mark supports no claim either way,
 * and says nothing rather than guessing.
 */
export function partialYearNote(year, maxPublishedDate) {
  if (year === null || year === undefined || !maxPublishedDate) return "";
  if (Number(String(maxPublishedDate).slice(0, 4)) !== Number(year)) return "";
  return `${year} is still accumulating: the newest CVE in this snapshot was published ` +
    `${maxPublishedDate}, so this is a partial year ranked beside full ones. Pick an ` +
    `earlier year to compare like with like.`;
}

/* ------------------------------------------------------------------------- the rankings
 *
 * A ranking item is `{label, value, detail, neutral}`: what the bar is called, how long it
 * is, what its tooltip says, and whether it is a cohort standing for an absence. Each fold
 * below turns one mart's rows into that shape and nothing else — the drawing is shared.
 */

/** The measures under a bar, as one line; a NULL prints as an em dash, never as a zero. */
const measures = (parts) => parts.join(" · ");

/**
 * The CWE-Top-25-style ranking, in the order `/aggregates/cwe-top-25` served it.
 *
 * The server ranks (by distinct-CVE volume, ties broken deterministically) and this keeps
 * that order: a second sort here would be a second opinion about what "top" means. A CWE
 * absent from the MITRE catalog — `NVD-CWE-noinfo` and its kin — has a NULL name because
 * weakness_mart LEFT JOINs cwe_dim to keep the coverage gap visible, so it is labelled by
 * its id alone rather than dropped or given an empty name.
 */
export function cweRanking(items) {
  return (items ?? []).map((row) => ({
    label: row.cwe_name ? `${row.cwe_id} · ${row.cwe_name}` : String(row.cwe_id ?? "—"),
    value: row.cve_count ?? 0,
    neutral: false,
    detail: measures([
      `${num(row.cve_count)} CVEs`,
      `KEV share ${pct(row.kev_share)}`,
      `avg EPSS ${row.avg_epss_score ?? "—"}`,
      `avg score ${row.avg_base_score ?? "—"}`,
    ]),
  }));
}

/**
 * The Top-20 affected products, off the one bounded aggregate (#151).
 *
 * `/aggregates/vendors` cuts the top N server-side — vendor_risk_mart is per (vendor,
 * product) and 120k+ rows in production — so this fold never sees the rest of the mart.
 * A product whose CVEs NVD has not scored keeps its count and shows no score: avg/max drop
 * NULL headline scores automatically, and excluding the product would hide it for the one
 * reason it is least the product's fault.
 */
export function productRanking(items) {
  return (items ?? []).map((row) => ({
    label: `${row.vendor} / ${row.product}`,
    value: row.cve_count ?? 0,
    neutral: false,
    detail: measures([
      `${num(row.cve_count)} CVEs`,
      `avg score ${row.avg_base_score ?? "—"}`,
      `max ${row.max_base_score ?? "—"}`,
      `${num(row.ranged_cve_count)} with version windows`,
    ]),
  }));
}

/* The label for the attack-vector cohort NVD published no Primary CVSS for. The mart keeps
 * it as a NULL attack_vector rather than dropping it, and it is named here for what it is:
 * a scoring gap, not a fifth kind of attack. */
const NO_VECTOR = "No headline CVSS";

/**
 * `exploitability_mart` folded to one bar per headline attack vector.
 *
 * The mart's grain is (vector x analysed x exploit-ref x patch-ref) over cve_fact — disjoint
 * groups, one CVE in exactly one of them — so these counts genuinely sum, which is what
 * makes both shares below well-defined.
 *
 * The patch-reference share is measured over the CVEs whose flag is actually KNOWN. A group
 * whose `has_patch_ref` never arrived is counted in the vector's volume and excluded from
 * the claim: reading it as false would accuse those CVEs of lacking a patch reference on
 * the strength of a field nobody sent. The un-analysed share rides beside it because the
 * two are entangled — NVD only assigns reference tags during its own analysis phase, so an
 * un-analysed CVE cannot carry a patch tag at all.
 */
export function vectorRanking(rows) {
  const byVector = new Map();
  for (const row of rows ?? []) {
    const key = row.attack_vector ?? NO_VECTOR;
    const bucket = byVector.get(key) ??
      { total: 0, known: 0, patched: 0, unanalyzed: 0 };
    const count = row.cve_count ?? 0;
    bucket.total += count;
    if (row.has_patch_ref === true || row.has_patch_ref === false) {
      bucket.known += count;
      if (row.has_patch_ref === true) bucket.patched += count;
    }
    if (row.is_analyzed === false) bucket.unanalyzed += count;
    byVector.set(key, bucket);
  }
  return [...byVector.entries()]
    .map(([label, b]) => ({
      label,
      value: b.total,
      neutral: label === NO_VECTOR,
      detail: measures([
        `${num(b.total)} CVEs`,
        `patch-reference share ${pct(b.known ? b.patched / b.known : null)}`,
        `${pct(b.total ? b.unanalyzed / b.total : null)} not analysed by NVD`,
      ]),
    }))
    .sort((a, b) => b.value - a.value || a.label.localeCompare(b.label));
}

/* ------------------------------------------------------- patch availability by year
 *
 * The one reading remediation.html left behind when the KEV worklist took its worklist
 * (#154): how much of each publication year carries a reference NVD tagged as a patch.
 *
 * Its other chart — KEV overdue without a patch reference, by year — does NOT come along.
 * #146 retired "overdue" as a headline for the reason that survives a change of page: it is
 * true of 99.6% of the KEV catalog, so as a measure it says almost nothing and says it
 * loudly. The KEV worklist states the unpatched backlog instead, once.
 */

/* The bands, in stacking order. `key` is the palette role the page hands in; `name` is what
 * a reader sees. "Not recorded" is the labelled absence — it is not a third state of the
 * world, it is the console refusing to read a missing flag as a false one. */
const PATCH_BANDS = [
  { key: "with", name: "With patch reference" },
  { key: "without", name: "No patch reference" },
  { key: "unknown", name: "Patch reference not recorded" },
];

/**
 * Fold `remediation_mart` to one bar per publication year.
 *
 * The mart's grain is (year, month, severity, patch-ref, advisory), so a year is many rows
 * and every one of them is summed in. Returns the same shape as the shell's trendSeries —
 * `{labels, series}` — because it is drawn the same way and read the same way.
 *
 * The unknown band is emitted only when something actually landed in it: the warehouse's
 * own has_patch_ref is COALESCEd to FALSE, so in practice it never does, and an
 * always-zero band would be a legend entry standing for nothing.
 */
export function patchByYear(rows) {
  const byYear = new Map();
  for (const row of rows ?? []) {
    if (row.year === null || row.year === undefined) continue;
    const bucket = byYear.get(row.year) ?? { with: 0, without: 0, unknown: 0 };
    const band = row.has_patch_ref === true ? "with"
      : row.has_patch_ref === false ? "without" : "unknown";
    bucket[band] += row.cve_count ?? 0;
    byYear.set(row.year, bucket);
  }
  const years = [...byYear.keys()].sort((a, b) => a - b);
  const series = PATCH_BANDS
    .map(({ key, name }) => ({ key, name, data: years.map((y) => byYear.get(y)[key]) }))
    .filter((s) => s.key !== "unknown" || s.data.some((n) => n > 0));
  return { labels: years.map(String), series: years.length ? series : [] };
}

/* ------------------------------------------------------------------------ the chart shapes
 *
 * Two builders for five charts: the severity trend is the shell's (shared with the Console
 * overview), the three rankings share rankingOption, and the stacked year bars are their
 * own because a stack is a different claim from a ranking.
 */

/* Room reserved for a ranking's category labels, in pixels, and the gap between them and
 * the plot. `labelWidth` is a per-chart decision — a CWE's full name needs far more than an
 * attack vector's one word — so it is a parameter with the long case as the default.
 *
 * It is an EXPLICIT gutter rather than ECharts' `containLabel`, which is the bug this
 * replaces: containLabel reserves space from the *measured* label boxes while
 * `axisLabel.width` lets a label draw up to the full width, so the two disagree exactly
 * when the longest label is truncated — and whether that happens depends on the data. The
 * CWE ranking laid out correctly for one publication year and drew its labels off the left
 * edge for the next. Reserving the same width the labels are truncated to cannot disagree
 * with itself.
 */
const LABEL_GAP = 12;

/* With the gutter explicit, containLabel is off, so the value axis's own labels and name
 * need their room stated too — they are no longer measured into the grid. */
const VALUE_AXIS_HEIGHT = 44;

/* Room on the right for the direct value labels, which sit outside the bar. */
const VALUE_LABEL_ROOM = 76;

/**
 * A ranked horizontal bar chart.
 *
 * Reversed on the way in because ECharts draws a category axis bottom-up and a ranking is
 * read top-down: rank 1 belongs at the top. One series, so there is no legend — the panel's
 * own heading names what is being counted — and every bar is directly labelled with its
 * value, which is also the relief for the thin end of the ramp against the surface.
 *
 * `neutral` is the colour for a cohort standing for an absence; every other bar takes
 * `color`. Both arrive as parameters, so this states the shape and never a hue.
 */
export function rankingOption(items, {
  base = {}, ink = {}, color, neutral, valueName = "CVEs", labelWidth = 320,
} = {}) {
  const ranked = [...items].reverse();
  return {
    ...base,
    legend: { show: false },
    tooltip: {
      ...base.tooltip,
      trigger: "item",
      formatter: (item) => {
        const row = ranked[item.dataIndex];
        return row ? `<b>${esc(row.label)}</b><br>${esc(row.detail ?? "")}` : "";
      },
    },
    grid: { ...base.grid, containLabel: false, left: labelWidth + LABEL_GAP,
            right: VALUE_LABEL_ROOM, bottom: VALUE_AXIS_HEIGHT },
    xAxis: { ...base.xAxis, type: "value", name: valueName,
             nameTextStyle: { color: ink.muted },
             splitLine: { lineStyle: { color: ink.grid } } },
    yAxis: { ...base.yAxis, type: "category", splitLine: { show: false },
             // Plain text, never markup: ECharts renders an axis label as text.
             data: ranked.map((row) => row.label),
             axisLabel: { color: ink.secondary, width: labelWidth, overflow: "truncate" } },
    series: [{
      type: "bar",
      barMaxWidth: 14,
      itemStyle: { borderRadius: [0, 4, 4, 0] },
      data: ranked.map((row) => ({
        value: row.value,
        itemStyle: { color: row.neutral ? neutral : color },
      })),
      label: { show: true, position: "right", color: ink.muted, fontSize: 11.5,
               formatter: (item) => Number(item.value).toLocaleString() },
    }],
  };
}

/**
 * The stacked patch-availability bars.
 *
 * Stacked, deliberately — and deliberately unlike the severity trend, which #148 finding 3
 * forbade stacking. The difference is whether the bands are parts of one whole: a year's
 * CVEs either carry a patch reference or do not, so the segments sum to something real,
 * where the unscored cohort has no score to be summed with the scored ones.
 *
 * The hairline between segments is the surface colour, so a stack reads as separated bands
 * rather than one continuous column.
 */
export function patchOption(patch, { base = {}, ink = {}, colors = {} } = {}) {
  return {
    ...base,
    color: patch.series.map((s) => colors[s.key]),
    legend: { ...base.legend, data: patch.series.map((s) => s.name) },
    xAxis: { ...base.xAxis, type: "category", data: patch.labels },
    yAxis: { ...base.yAxis, type: "value", name: "CVEs published",
             nameTextStyle: { color: ink.muted } },
    series: patch.series.map((s, i) => ({
      name: s.name,
      type: "bar",
      stack: "patch",
      data: s.data,
      itemStyle: {
        borderColor: ink.surface,
        borderWidth: 1,
        // Only the top of the column is rounded; the segments below it butt against it.
        borderRadius: i === patch.series.length - 1 ? [4, 4, 0, 0] : 0,
      },
    })),
  };
}

/* ------------------------------------------------------------------------ the rendering */

/** The year picker for the Top-25, or nothing at all when no year list could be built. */
function yearPickerHTML(years, selected) {
  if (!years?.length) return "";
  return `<div class="filters"><label for="cwe-year">Publication year</label>` +
    `<select id="cwe-year" aria-label="Publication year">` +
    years.map((year) => `<option value="${esc(year)}"` +
      `${Number(year) === Number(selected) ? " selected" : ""}>${esc(year)}</option>`)
      .join("") +
    `</select></div>`;
}

/** A statement about what a reading means, and where the tab that owns it explains it. */
const caveat = (text, anchor) =>
  `<p class="callout">${esc(text)} ` +
  `<a href="methodology.html#${esc(anchor)}">See Methodology.</a></p>`;

/**
 * Where a chart goes, in whichever of its four states it is in.
 *
 * The frame is emitted only once there is something to draw into it: ECharts initialises
 * against a live element, and an empty 300px box reads as "no data" rather than as "not
 * yet" — the rule the Console overview set (#153). The fourth state is the one a chart page
 * adds to that: a call that landed and returned nothing. `/aggregates/cwe-top-25` documents
 * it outright (a year with no rows is an empty list, never an error), and an empty plot
 * frame would be the same silent blank the banner contract exists to prevent.
 */
function chartSlot(id, { ready, count, what, failed = false, empty, tall = false }) {
  if (failed || !ready) return pendingHTML(what, failed);
  if (count === 0) return `<div class="empty">${esc(empty)}</div>`;
  return `<div class="chart${tall ? " tall" : ""}" id="${id}"></div>` +
    `<div id="${id}-table"></div>`;
}

function trendPanelHTML({ stats, trend, failed = {} }) {
  const note = unscoredNote(stats);
  return panelHTML(
    "CVEs published per month, by headline severity",
    "Every month the catalog carries, one line per severity. Lines rather than a stack: " +
    "the cohort NVD has not scored outnumbers every scored band, and stacking would bury " +
    "the four that carry meaning under the one that carries none.",
    chartSlot("trend-chart", {
      ready: trend, count: trend?.labels?.length, failed: failed.trend,
      what: "the severity trend",
      empty: "This snapshot carries no published CVEs to trend.",
    }) +
    (note ? `<p class="callout">${esc(note)}</p>` : ""));
}

function cwePanelHTML({ cwe, years = [], maxPublishedDate = null, failed = {} }) {
  const year = cwe?.year ?? null;
  const partial = partialYearNote(year, maxPublishedDate);
  return panelHTML(
    "Top 25 weakness classes (CWE)",
    year === null
      ? "The CWE-Top-25-style ranking for one publication year, by distinct affected CVEs."
      : `The CWE-Top-25-style ranking for CVEs published in ${year}, by distinct affected ` +
        `CVEs. KEV share, average EPSS and average base score ride in each bar's tooltip.`,
    yearPickerHTML(years, year) +
    chartSlot("cwe-chart", {
      ready: cwe, count: cwe?.items?.length, failed: failed.cwe, tall: true,
      what: "the weakness ranking",
      empty: `No CVE published in ${year} carries a CWE mapping in this snapshot.`,
    }) +
    (partial ? `<p class="callout">${esc(partial)}</p>` : "") +
    caveat("A CWE id MITRE's catalog does not name — NVD-CWE-noinfo and its kin — keeps " +
           "its id and ranks on the CVEs mapped to it; it is a gap in the mapping, not a " +
           "weakness class.", "unscored"));
}

function productPanelHTML({ vendors, failed = {} }) {
  return panelHTML(
    "Top 20 products by affected-CVE count",
    "Distinct CVEs per (vendor, product), as NVD's CPE dictionary spells them. Average " +
    "and maximum headline score, and how many of those CVEs pin an affected-version " +
    "window, ride in each bar's tooltip.",
    chartSlot("product-chart", {
      ready: vendors, count: vendors?.length, failed: failed.vendors, tall: true,
      what: "the product ranking",
      empty: "No CVE in this snapshot carries CPE product data.",
    }) +
    caveat("This ranks the CVEs that carry CPE product data, and a large share of the " +
           "catalog carries none — so a product low on this list may be under-reported " +
           "rather than safe, and a vendor that spells its name two ways is two products " +
           "here.", "coverage"));
}

function patchPanelHTML({ remediation, failed = {} }) {
  return panelHTML(
    "Patch-reference availability by publication year",
    "How much of each year's catalog carries a reference NVD tagged as a patch. Stacked, " +
    "because the two bands are parts of one whole — every published CVE is in exactly one.",
    chartSlot("patch-chart", {
      ready: remediation, count: remediation?.length, failed: failed.remediation,
      what: "patch-reference availability",
      empty: "This snapshot carries no published CVEs to break down.",
    }) +
    caveat("“No patch reference” means no reference NVD tagged as one — never that no fix " +
           "exists. It breaks in two ways: a vendor can ship a fix NVD never links, and " +
           "reference tags are only assigned during NVD's own analysis phase.", "patch"));
}

function vectorPanelHTML({ exploitability, failed = {} }) {
  return panelHTML(
    "CVEs by headline attack vector",
    "The Primary CVSS attack vector, with the cohort NVD published no Primary score for " +
    "kept visible rather than dropped. Patch-reference share and un-analysed share ride " +
    "in each bar's tooltip.",
    chartSlot("vector-chart", {
      ready: exploitability, count: exploitability?.length,
      failed: failed.exploitability, what: "the attack-vector distribution",
      empty: "This snapshot carries no CVEs to break down by attack vector.",
    }) +
    caveat("The patch-reference share under each vector is measured over the CVEs whose " +
           "flag is known, and the un-analysed share beside it is why that matters: an " +
           "un-analysed CVE cannot carry a patch tag at all.", "patch"));
}

/**
 * The whole document, repainted as each call lands.
 *
 * One function rather than five mounted regions, for the reason the Methodology tab gives:
 * the page is small, every panel is a pure function of the state, and repainting all of it
 * means a late-landing call can never leave two panels describing different states of the
 * same snapshot. The page re-initialises the charts after each paint (analytics.html), and
 * the year picker's listener is delegated so a repaint cannot detach it.
 */
export function documentHTML(state = {}) {
  return trendPanelHTML(state) +
    cwePanelHTML(state) +
    productPanelHTML(state) +
    patchPanelHTML(state) +
    vectorPanelHTML(state);
}
