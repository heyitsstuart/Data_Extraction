/* The security-ops console's shared shell (issue 152, design D accepted in #143).
 *
 * Five tabs, two layout archetypes, one set of primitives. The tab bar and the archetype
 * skeleton are static HTML in each page — so the chrome paints even if this module never
 * loads — and everything below the chrome is built here, once, for every tab to reuse:
 *
 *   relativeChips()   the filter-relative signal chips (#148 finding 4)
 *   cveListHTML()     a list of CVE rows in either accepted form (#143):
 *   cveRowHTML()        design D's two-line row, for the 470px navigator
 *   cveWideRowHTML()    B's full-width row, for a list that has the whole pane
 *   filterRows()      the severity/KEV chip filters, as a predicate over rows
 *   panelHTML()       an idle pane's panel, its pendingHTML() no-data state, and the
 *   sliceLoader()       loader that fills them one landing call at a time
 *   kpiRowHTML()      the tile row an idle pane opens with (the tiles are each tab's own)
 *   cveDetailHTML()   the shared /cves/{id} detail, rendered in the workbench's right pane
 *   urlWithSelection()/selectionFromUrl()  selection <-> ?cve= (map requirement 1)
 *   workbench()       the split pane's list -> detail wiring over those two
 *
 * Everything except workbench() is value-in / value-out with no DOM access, which is what
 * makes it unit-testable under `node --test` (tests/js/shell.test.mjs).
 *
 * Failures report through common.js's showBanner — one error surface, never a second
 * differently-behaved one (map requirement 2). Charts, when the charting tabs add them,
 * use the vendored ECharts under ../vendor/ and never a CDN (map requirement 3).
 */

import { esc, showBanner, apiBase, SEVERITIES } from "../common.js";

/* Severity keeps colour + label together (the status-chip rule); anything NVD has not
 * scored is the labelled neutral, never a series hue. */
const sevClass = (severity) =>
  SEVERITIES.includes(severity) ? severity.toLowerCase() : "none";

/* Missing is missing: every formatter prints the em dash rather than coercing an absent
 * measure into a number, so "not scored" never reads as "scored zero". */
const dash = (value, format) =>
  value === null || value === undefined ? "—" : format(value);

/* Always one decimal: a column mixing "10" and "9.8" breaks the tabular alignment design
 * D leans on, and the score is the reason the chip alone was not enough (#143). */
export const scoreText = (value) => dash(value, (v) => Number(v).toFixed(1));

export const num = (value) => dash(value, (v) => Number(v).toLocaleString());

export const pct = (value) => dash(value, (v) => (v * 100).toFixed(1) + "%");

/** A probability at full precision — EPSS's own scale, where 0.001 and 0.01 differ. */
export const probability = (value) => dash(value, (v) => Number(v).toFixed(3));

export function chipHTML({ text, cls }) {
  return `<span class="chip ${cls}">${esc(text)}</span>`;
}

/* EPSS as a meter + number. The fill is rounded to whole percent (0.97 * 100 is
 * 97.00000000000001 in binary floating point, which would land in the style attribute).
 * A non-zero probability is floored at 2% so a real-but-tiny one still reads as present
 * rather than absent — but a true zero draws no bar at all, because the floor is there to
 * make a small signal visible, not to invent one. */
export function epssMeterHTML(score) {
  if (score === null || score === undefined) return '<span class="muted">—</span>';
  const width = score > 0 ? Math.max(2, Math.round(score * 100)) : 0;
  return `<span class="meter" title="EPSS ${score.toFixed(5)}">` +
    `<span class="track"><span class="fill" style="width:${width}%"></span></span>` +
    `<span class="num epss">${score.toFixed(2)}</span></span>`;
}

/* ------------------------------------------------------------------ signal dimensions
 *
 * A dimension is a signal an operator triages on: how to read it off a row, how to chip
 * the value, and which cell of the row the chip belongs in. `chip` returning null means
 * "this value has nothing worth saying" — the absence of a KEV chip already says not-KEV,
 * so a list where nothing is KEV states it neither per row nor in the header.
 */

/* A flag the API did not send is unknown, not false: a row missing `has_patch_ref` must
 * not be accused of having no patch. Reading it as null keeps missing data missing (the
 * pipeline's own rule) and chips nothing, where `!row.field` would have asserted a signal
 * the snapshot never claimed. */
const flag = (value) => (value === null || value === undefined ? null : !!value);

export const DIMENSIONS = [
  { key: "ransomware", slot: "signal", read: (r) => flag(r.known_ransomware_use),
    chip: (on) => (on === true ? { text: "RANSOM", cls: "ransom" } : null) },
  { key: "kev", slot: "signal", read: (r) => flag(r.is_kev),
    chip: (on) => (on === true ? { text: "KEV", cls: "kev" } : null) },
  { key: "patch", slot: "signal", read: (r) => flag(r.has_patch_ref),
    chip: (has) => (has === false ? { text: "no patch", cls: "none" } : null) },
  { key: "severity", slot: "severity", read: (r) => r.base_severity ?? null,
    chip: (severity) => ({ text: severity ?? "Unscored", cls: sevClass(severity) }) },
];

/**
 * Chip a list *relative to itself* (#148 finding 4).
 *
 * The prototype showed signal chips losing all discriminating power under a filter: in a
 * KEV-only queue every row wears KEV + RANSOM + no-patch + CRITICAL, and a column where
 * every cell is identical distinguishes nothing while costing the most visual weight on
 * the page. So a dimension that varies across the shown list is chipped per row, and a
 * dimension constant across it is demoted to a single statement in the list header.
 *
 * Note that this makes the chips a property of the *list*, not of the CVE: the same row
 * chips differently in an all-KEV queue than in a mixed search result. That is the point.
 *
 * @param {object[]} rows the currently shown rows, already filtered
 * @param {object[]} dimensions signal dimensions, in render order
 * @returns {{rows: object[][], header: object[]}} per-row chips, and the demoted constants
 */
export function relativeChips(rows, dimensions = DIMENSIONS) {
  const perRow = rows.map(() => []);
  const header = [];
  if (!rows.length) return { rows: perRow, header };

  for (const dimension of dimensions) {
    const values = rows.map(dimension.read);
    const constant = values.every((value) => Object.is(value, values[0]));
    if (constant) {
      const chip = dimension.chip(values[0]);
      if (chip) header.push({ ...chip, slot: dimension.slot, key: dimension.key });
      continue;
    }
    values.forEach((value, i) => {
      const chip = dimension.chip(value);
      if (chip) perRow[i].push({ ...chip, slot: dimension.slot, key: dimension.key });
    });
  }
  return { rows: perRow, header };
}

/* ------------------------------------------------------------------------- the row
 *
 * Design D's two-line row: B's full-width queue information set folded onto two lines so
 * it fits the 470px navigator without truncating anything to uselessness. Line one is the
 * identity and the verdict (rank, id, varying signals, severity + CVSS score); line two is
 * the evidence (EPSS meter, description).
 *
 * `evidence` lets a tab replace what that second line shows *before* the description while
 * keeping line one — the part that says which CVE this is and how bad it is — identical
 * everywhere. It is the seam the KEV worklist uses (#154) to show the EPSS band that its
 * ranking is built on where the Console feed shows the raw meter, rather than growing a
 * third row form whose identity line could drift from these two.
 */
export function cveRowHTML(row, {
  rank, chips = [], selected = false, evidence = epssMeterHTML(row.epss_score),
} = {}) {
  const signals = chips.filter((c) => c.slot === "signal").map(chipHTML).join("");
  const severity = chips.filter((c) => c.slot === "severity").map(chipHTML).join("");
  return `<div class="crow" role="option" data-cve-id="${esc(row.cve_id ?? "")}" ` +
    `aria-selected="${selected ? "true" : "false"}" tabindex="0">` +
    `<span class="rank num">${String(rank).padStart(2, "0")}</span>` +
    `<span class="cve-id">${esc(row.cve_id ?? "")}</span>` +
    `<span class="signals">${signals}</span>` +
    `<span class="sev">${severity}<b class="score num">${scoreText(row.base_score)}</b></span>` +
    `<span class="evidence">${evidence}` +
    `<span class="txt">${esc(row.description ?? row.short_description ?? "")}</span>` +
    `</span></div>`;
}

/* B's full-width row, the second form #143 accepted: the same information set as above,
 * but on one line because a list that owns the whole pane (the Console overview's KEV
 * teaser) has the width design D had to fold away. Same data attribute, so selection works
 * identically wherever the row is used. */
export function cveWideRowHTML(row, { rank, chips = [], selected = false } = {}) {
  const signals = chips.filter((c) => c.slot === "signal").map(chipHTML).join("");
  const severity = chips.filter((c) => c.slot === "severity").map(chipHTML).join("");
  return `<div class="wrow" role="option" data-cve-id="${esc(row.cve_id ?? "")}" ` +
    `aria-selected="${selected ? "true" : "false"}" tabindex="0">` +
    `<span class="rank num">${String(rank).padStart(2, "0")}</span>` +
    `<span class="cve-id">${esc(row.cve_id ?? "")}</span>` +
    `<span class="sev">${severity}<b class="score num">${scoreText(row.base_score)}</b></span>` +
    `<span class="epss">${epssMeterHTML(row.epss_score)}</span>` +
    `<span class="signals">${signals}</span>` +
    `<span class="txt">${esc(row.description ?? row.short_description ?? "")}</span>` +
    `</div>`;
}

/**
 * Render a list of CVE rows with its filter-relative chips.
 *
 * Returns the header and the list separately because they live in different parts of the
 * split-pane skeleton — the header sits with the row count above the scroll container, so
 * the demoted constants stay visible while the list scrolls. `header` is the *contents* of
 * the skeleton's own `.lhead` strip, not a second wrapper around it, so that an empty
 * header leaves the strip empty and CSS's `:empty` collapses it.
 *
 * `row` chooses the row form. It is a parameter rather than a second list function because
 * the chip computation above it — the part with rules in it — must not exist twice: a wide
 * list and a folded list of the same rows differ in their markup, never in what they say.
 *
 * @returns {{header: string, list: string}} both empty-safe; header is "" when nothing
 *   is constant across the list, so no strip is drawn
 */
export function cveListHTML(rows, {
  dimensions = DIMENSIONS, selected = null, empty = "No CVEs match this filter.",
  row: rowHTML = cveRowHTML,
} = {}) {
  if (!rows.length) return { header: "", list: `<div class="empty">${esc(empty)}</div>` };
  const chips = relativeChips(rows, dimensions);
  const header = chips.header.length
    ? `<span class="lhead-label">Every row</span>` + chips.header.map(chipHTML).join("")
    : "";
  const list = rows.map((row, i) => rowHTML(row, {
    rank: i + 1, chips: chips.rows[i], selected: row.cve_id === selected,
  })).join("");
  return { header, list };
}

/* ---------------------------------------------------------------------- the filters
 *
 * The severity/KEV chips narrow whatever list is showing — the recent-activity feed or a
 * search result — so they are a predicate over rows, not a query parameter: the lists they
 * filter arrive whole and small (a strand, a page of search hits), and re-fetching to
 * un-press a chip would make a local decision cost a round trip.
 */

/**
 * The rows a set of pressed filter chips leaves showing.
 *
 * Severities are OR-ed with each other (nobody means "CRITICAL *and* HIGH" of one CVE) and
 * AND-ed with every other pressed chip. A row NOBODY scored is still excluded by any
 * severity filter — "unscored" is not a severity, and letting it match would be claiming
 * knowledge the pipeline does not have.
 *
 * The severity read is the EFFECTIVE one (NVD's rating, else the CNA's), matching what the
 * /cves endpoint does by default: pressing CRITICAL is a question about the CVE, not about
 * NVD's queue, and on the real catalog the NVD-only reading hides 85 critical CVEs that are
 * in CISA KEV. Falls back to `base_severity` for rows from a snapshot published before the
 * effective column existed, so an older bundle filters exactly as it used to.
 *
 * Every flag test is `=== true` / `=== false` rather than truthiness, for the shell's
 * standing reason: a field the API did not send is unknown, and a "no patch reference"
 * filter must not sweep in rows nobody ever checked.
 *
 * @param {object[]} rows
 * @param {{kev?: boolean, severities?: Iterable<string>, ransomware?: boolean,
 *          noPatch?: boolean}} filters
 */
export function filterRows(rows, {
  kev = false, severities = [], ransomware = false, noPatch = false,
} = {}) {
  const wanted = new Set(severities);
  return rows.filter((row) =>
    (!kev || row.is_kev === true) &&
    (!ransomware || row.known_ransomware_use === true) &&
    (!noPatch || row.has_patch_ref === false) &&
    (!wanted.size || wanted.has(row.effective_base_severity ?? row.base_severity)));
}

/**
 * What a severity-filtered result is actually made of, or "" when it needs no saying.
 *
 * Filtering on the effective severity means a result can hold more CVEs than the KPI tile
 * for that severity counts — the tile measures NVD's ratings, the filter finds CVEs. That
 * is the intended difference, but an unexplained mismatch between two numbers on the same
 * screen reads as a bug, so the list states its own composition rather than leaving the
 * reader to reconcile it.
 *
 * Says nothing when no severity chip is pressed, or when every match is NVD-rated anyway —
 * a note that appears on every list is a note nobody reads.
 */
export function filterCompositionNote(rows, { severities = [] } = {}) {
  if (![...severities].length || !rows?.length) return "";
  const cnaOnly = rows.filter((r) => r.score_provenance === "SECONDARY_ONLY").length;
  if (!cnaOnly) return "";
  const nvd = rows.length - cnaOnly;
  return `${num(rows.length)} shown — ${num(nvd)} rated by NVD, ` +
    `${num(cnaOnly)} by a CNA or vendor NVD has not assessed yet.`;
}

/* ------------------------------------------------------------------- the idle pane
 *
 * A tab's right pane while nothing is selected is a stack of panels that fill in slice by
 * slice as its calls land — the pane paints immediately rather than staying blank until the
 * slowest response returns. The three pieces of that pattern live here because Console and
 * KEV already share them and the tabs still to come (#155–#157) will too.
 */

/**
 * One panel of an idle pane: a heading, an optional statement under it, and its body.
 *
 * `id` makes a panel linkable from elsewhere in the console — the Analytics tab's caveats
 * point at the Methodology limitation that owns each one (#157), and a cross-tab link to a
 * document as long as that one has to land on the paragraph, not the top of the page.
 */
export function panelHTML(title, sub, body, { id = null } = {}) {
  return `<div class="cpanel"${id ? ` id="${esc(id)}"` : ""}><h2>${esc(title)}</h2>` +
    (sub ? `<p class="sub">${esc(sub)}</p>` : "") + body + `</div>`;
}

/**
 * What a panel says while it has no data.
 *
 * Two states, never conflated: still loading, and could not be loaded. A failed call has
 * already raised the shared banner (map requirement 2) — this is the second half of that,
 * saying so *where the data would have been*, because an empty box reads as "no data".
 */
export function pendingHTML(what, failed = false) {
  return failed
    ? `<div class="empty">${esc(what)} could not be loaded — see the banner above.</div>`
    : `<div class="spinner">Loading ${esc(what)}…</div>`;
}

/**
 * A loader for one slice of a tab's data, on the console's shared failure contract.
 *
 * Each call lands independently: a slow or failing one must not hold the rest of the tab
 * blank. A failure is recorded in `failed` (so the panel with no data can say so) and
 * raised on the banner, and never rejects — the tab's `Promise.all` over its slices must
 * not be abandoned because one of them failed.
 *
 * @param {object} options.failed the record of which slices failed, keyed as passed to load
 * @param {function} options.after run after every slice, failed or not, with its key —
 *   where a tab repaints whatever the new data belongs to
 */
export function sliceLoader({ api, failed, after }) {
  return async function load(key, what, path, apply) {
    try {
      apply(await api(path));
    } catch (err) {
      failed[key] = true;
      showBanner(`Could not load ${what}: ${err.message}`);
    }
    after?.(key);
  };
}

/* --------------------------------------------------------------------------- the KPIs
 *
 * The tile row every tab's idle pane opens with: label, value, and an optional hint that
 * owns whatever the measure is a proxy for. The tiles themselves — which measures, and how
 * they are worded — belong to each tab; only their markup is shared, so two tabs can
 * headline different numbers but never render them as two different-looking objects.
 * Values arrive already formatted (num()/pct()), so a NULL the mart left unset reaches the
 * page as an em dash rather than as a zero.
 */
export function kpiRowHTML(tiles) {
  if (!tiles.length) return "";
  return `<div class="kpis">` + tiles.map((t) =>
    `<div class="tile"><div class="k">${esc(t.label)}</div>` +
    `<div class="v num">${esc(t.value)}</div>` +
    (t.hint ? `<div class="hint">${esc(t.hint)}</div>` : "") + `</div>`).join("") +
    `</div>`;
}

/* -------------------------------------------------------------- the severity trend
 *
 * CVEs published per month by headline severity, as a MULTI-LINE chart — deliberately not a
 * stack (#148 finding 3): CVEs NVD has not scored outnumber every scored band, so stacking
 * buries the four that carry meaning under the one that carries none. Unscored gets its own
 * line, labelled "Unscored by NVD" — it is a coverage gap, not a severity — and the neutral
 * the palette reserves for absence.
 *
 * Shared by the Console overview (#153, trailing five years in a half-pane) and the
 * Analytics tab (#157, the whole series at document width). They differ only in how many
 * months they show, so the fold takes the window as a parameter and the rules — which
 * series exist, what a missing month means, what the chart's shape is — exist once.
 */

/* The trend's series, in reading order: the severity ramp from most to least severe, then
 * the labelled absence. `key` is the palette role and the mart's own value ("Unscored"
 * standing for SQL NULL); `name` is what a reader sees. */
export const TREND_SERIES = [
  ...SEVERITIES.map((s) => ({ key: s, name: s[0] + s.slice(1).toLowerCase() })),
  { key: "Unscored", name: "Unscored by NVD" },
];

/**
 * Fold `severity_trends_mart` rows into one line per severity over the trailing months.
 *
 * A (month, severity) pair the mart does not carry is a real zero — the mart groups
 * observed CVEs, so its absence means none were published — which is why the gaps are
 * filled rather than left null: a line that skips a month would read as missing data.
 *
 * `months` is the trailing window, and `null` (the default) means every month the mart
 * carries: the fold has no opinion about how much history is worth showing, because that
 * is a property of the pane it is drawn in, not of the data.
 *
 * @returns {{labels: string[], series: {key: string, name: string, data: number[]}[]}}
 */
export function trendSeries(rows, { months = null } = {}) {
  const label = (row) => `${row.year}-${String(row.month).padStart(2, "0")}`;
  const every = [...new Set((rows ?? []).map(label))].sort();
  const labels = months ? every.slice(-months) : every;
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

/**
 * A `{labels, series}` fold as the columns and rows of its data table.
 *
 * The always-available non-colour reading beside a multi-series chart is the chart's own
 * data, one row per label with a column per series. Both this shape's producers —
 * `trendSeries` here and the Analytics tab's `patchByYear` — are drawn the same way and so
 * are read the same way; without this the projection was inlined at all three call sites
 * (the Console overview's trend, and Analytics' trend and patch), differing only in the
 * name of the label column. `keyName` is that column's header ("month", "year").
 *
 * @returns {{columns: string[], rows: object[]}} ready for common.js's renderTable
 */
export function seriesTable(keyName, { labels, series } = { labels: [], series: [] }) {
  return {
    columns: [keyName, ...series.map((s) => s.name)],
    rows: labels.map((label, i) => Object.fromEntries([
      [keyName, label], ...series.map((s) => [s.name, s.data[i]]),
    ])),
  };
}

/**
 * The trend's backlog callout: what the "Unscored by NVD" line actually means.
 *
 * Until issue 158 this had to end on a hedge — "a CVE MAY still carry a vendor's own score
 * the pipeline does not ingest" — because nothing measured how many did. The pipeline now
 * folds that score in beside NVD's, so the note states the split instead of gesturing at
 * it. The two counts come straight off the KPI mart and reconcile with `unscored_count`;
 * when a snapshot predates them the note falls back to the bare share rather than guessing.
 */
export function unscoredNote(stats) {
  if (!stats || !stats.total_cves || stats.unscored_count === null ||
      stats.unscored_count === undefined) {
    return "";
  }
  const share = pct(stats.unscored_count / stats.total_cves);
  const head = `${share} of the catalog (${num(stats.unscored_count)} CVEs) carries no NVD ` +
    `CVSS score. That line is a coverage backlog, not a low-severity one`;
  const { secondary_only_count: secondaryOnly, no_score_anywhere_count: nowhere } = stats;
  if (secondaryOnly === null || secondaryOnly === undefined ||
      nowhere === null || nowhere === undefined) {
    return `${head}.`;
  }
  return `${head} — ${num(secondaryOnly)} of them are scored by their CNA or vendor ` +
    `instead, and only ${num(nowhere)} have no score from any source at all.`;
}

/* ---------------------------------------------------------------------- the detail
 *
 * The shared /cves/{id} view rendered in the right pane of Console, KEV and Products (and
 * reachable on its own through ?cve=). One component, so the three tabs cannot drift into
 * three subtly different readings of the same CVE.
 */
/**
 * The CNA/vendor CVSS line, stated BESIDE NVD's rather than folded into it (issue 158).
 *
 * The pipeline now distinguishes three cases, and that distinction is only worth drawing if
 * the pane says which one it is:
 *
 *   SECONDARY_ONLY — NVD has not scored it, but its CNA or vendor has. This is the case the
 *                    console used to get wrong: the em dash in the CVSS cell above reads as
 *                    "harmless" when the real answer is "nobody at NIST has looked yet".
 *   NVD           — both scores exist. Shown only when they DISAGREE on severity; agreement
 *                    is noise, and a pane that prints every concurring score teaches readers
 *                    to skip the line that matters.
 *   NONE          — genuinely unscored anywhere. Stated outright, because "no score shown"
 *                    and "no score exists" have to stop looking identical.
 */
export function secondaryScoreHTML(cve) {
  if (!cve) return "";
  if (cve.score_provenance === "NONE") {
    return `<div class="scorenote muted">No CVSS score from NVD, and none from any CNA or ` +
      `vendor either — here, unscored means unscored, not low.</div>`;
  }
  const score = cve.secondary_base_score;
  if (score === null || score === undefined) return "";

  // scorer_count counts DISTINCT sources, so "+N other" is the disagreement not shown.
  const others = (cve.secondary_scorer_count ?? 1) - 1;
  const also = others > 0
    ? ` (+${others} other ${others === 1 ? "source" : "sources"})` : "";
  const attribution = `${esc(cve.secondary_source_identifier ?? "an unnamed source")}` +
    `${cve.secondary_cvss_version ? `, CVSS ${esc(cve.secondary_cvss_version)}` : ""}${also}`;

  if (cve.score_provenance === "SECONDARY_ONLY") {
    return `<div class="scorenote">NVD has not scored this CVE. ` +
      chipHTML({ text: cve.secondary_base_severity ?? "—",
                 cls: sevClass(cve.secondary_base_severity) }) +
      ` <b class="num">${scoreText(score)}</b> — scored by ${attribution}.</div>`;
  }
  if (cve.base_severity && cve.secondary_base_severity &&
      cve.base_severity !== cve.secondary_base_severity) {
    return `<div class="scorenote muted">${attribution} rates this ` +
      `${esc(cve.secondary_base_severity)} (${scoreText(score)}), against NVD's ` +
      `${esc(cve.base_severity)}.</div>`;
  }
  return "";
}

export function cveDetailHTML(cve, { apiBase = "" } = {}) {
  if (!cve) return "";
  const raw = `${apiBase}/cves/${encodeURIComponent(cve.cve_id ?? "")}`;
  const flags = [
    cve.has_patch_ref
      ? { text: "Patch ref", cls: "low" } : { text: "No patch ref", cls: "none" },
    cve.has_exploit_ref ? { text: "Exploit ref", cls: "high" } : null,
    cve.has_vendor_advisory ? { text: "Vendor advisory", cls: "" } : null,
    cve.is_rejected ? { text: "Rejected", cls: "critical" } : null,
  ].filter(Boolean).map(chipHTML).join("");

  // The KEV box is CISA's own text — the required action and the deadline an operator is
  // actually held to — so it is raised out of the field list, not folded into it.
  const kev = cve.is_kev ? `
    <div class="kevbox">
      <h3>CISA KEV — known exploited</h3>
      <div class="kev-name">${esc(cve.kev_vulnerability_name ?? "")}</div>
      <div class="kev-desc">${esc(cve.kev_short_description ?? "")}</div>
      <div class="kev-action"><span class="muted">Required action</span>
        ${esc(cve.kev_required_action ?? "—")}</div>
      <div class="kev-dates">
        <span class="muted">Added</span> <b class="mono">${esc(cve.kev_date_added ?? "—")}</b>
        <span class="muted">Due</span> <b class="mono">${esc(cve.kev_due_date ?? "—")}</b>
        ${cve.known_ransomware_use ? chipHTML({ text: "Ransomware", cls: "ransom" }) : ""}
      </div>
    </div>` : "";

  const chipList = (values) => (values ?? []).length
    ? values.map((v) => chipHTML({ text: v, cls: "" })).join("")
    : '<span class="muted">—</span>';

  return `<div class="detail">
    <div class="dtitle">
      <span class="cve-id">${esc(cve.cve_id ?? "")}</span>
      ${chipHTML({
        // "Unscored" is only truthful when nothing scored it; when a CNA did, the chip says
        // whose gap this is and the line under the scorebar says what they scored it.
        text: cve.base_severity ??
          (cve.score_provenance === "SECONDARY_ONLY" ? "No NVD score" : "Unscored"),
        cls: sevClass(cve.base_severity),
      })}
      ${cve.is_kev ? chipHTML({ text: "KEV", cls: "kev" }) : ""}
      <span class="status muted">${esc(cve.vuln_status ?? "")}</span>
    </div>
    <div class="scorebar">
      ${[["CVSS base", scoreText(cve.base_score)],
         ["EPSS", probability(cve.epss_score)],
         ["EPSS pctl", pct(cve.epss_percentile)],
         ["Products", num(cve.product_count)],
         ["Refs", num(cve.reference_count)]]
        .map(([k, v]) =>
          `<div class="scorecell"><div class="k">${k}</div><div class="v num">${v}</div></div>`)
        .join("")}
    </div>
    ${secondaryScoreHTML(cve)}
    ${kev}
    <div class="desc">${esc(cve.description ?? "")}</div>
    <div class="chips">${flags}</div>
    <dl>
      <dt>Published</dt><dd class="mono">${esc(cve.published_date ?? "—")}</dd>
      <dt>Attack vector</dt>
      <dd>${esc(cve.attack_vector ?? "—")}
        <span class="muted">/ complexity</span> ${esc(cve.attack_complexity ?? "—")}</dd>
      <dt>Privileges / UI</dt>
      <dd>${esc(cve.privileges_required ?? "—")}
        <span class="muted">/</span> ${esc(cve.user_interaction ?? "—")}</dd>
      <dt>Weaknesses</dt>
      <dd class="chips">${chipList(cve.cwe_ids)}
        ${cve.primary_cwe_name ? `<span class="sec">${esc(cve.primary_cwe_name)}</span>` : ""}</dd>
      <dt>Vendors</dt><dd class="chips">${chipList(cve.top_vendors)}</dd>
    </dl>
    <div class="outlinks">
      <a href="${esc(raw)}" target="_blank" rel="noopener">Raw JSON</a>
      <span class="muted"> · </span>
      <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.cve_id ?? "")}"
         target="_blank" rel="noopener">NVD</a>
    </div>
  </div>`;
}

/* ------------------------------------------------------------------- the deep link
 *
 * Selection and the address bar are two views of one state (map requirement 1: a hosted
 * console needs shareable links). These two functions are that mapping, kept free of the
 * DOM so the round trip — select, share, paste, Back — is pinned by a unit test rather
 * than only by clicking through a browser.
 */

/** The CVE a URL's query string selects, or null for the tab's idle view. */
export function selectionFromUrl(search) {
  return new URLSearchParams(search).get("cve") || null;
}

/** `href` with its selection set to `cveId`, or removed entirely when there is none. */
export function urlWithSelection(href, cveId) {
  const url = new URL(href);
  if (cveId) url.searchParams.set("cve", cveId);
  else url.searchParams.delete("cve");
  return url.href;
}

/* --------------------------------------------------------------------- the workbench
 *
 * Archetype A's behaviour, shared by Console / KEV / Products: the left pane lists, the
 * right pane holds the tab's own overview until a row is selected and the shared detail
 * after. Selecting never loses your place in the list (the list is not re-rendered), and
 * the selection is written to ?cve= so the view is shareable.
 *
 * Every failure inside here lands on the shared banner rather than an empty right pane.
 */
export function workbench({
  header, list, detail, count, api, idle, onIdle,
  /* How this tab's list reads its rows. The defaults are the Console's — the shared signal
   * dimensions, the folded row, and a plain row count — and a tab overrides them where its
   * list means something the default cannot say: the KEV worklist chips the EPSS band its
   * ranking is built on (#154) and counts in "known-exploited" rather than in rows, which
   * is where its constant KEV dimension is demoted to (#148 finding 4). */
  dimensions = DIMENSIONS,
  row: rowHTML = cveRowHTML,
  countText = (n) => `${n} ${n === 1 ? "row" : "rows"}`,
}) {
  let rows = [];
  let empty;
  let selected = null;

  const paint = () => {
    const rendered = cveListHTML(rows, {
      dimensions, row: rowHTML, selected, ...(empty ? { empty } : {}),
    });
    if (header) header.innerHTML = rendered.header;
    list.innerHTML = rendered.list;
    if (count) count.textContent = countText(rows.length);
  };

  const markSelection = () => {
    for (const el of list.querySelectorAll(".crow")) {
      el.setAttribute("aria-selected", String(el.dataset.cveId === selected));
    }
  };

  /* `onIdle` gets the pane back after it is painted, because some of what an overview
   * needs cannot be expressed as a string: a chart has to be initialised against a live
   * element. Passing the element rather than letting the tab query the document keeps the
   * decoration scoped to the pane the shell just wrote. */
  const showIdle = () => {
    selected = null;
    markSelection();
    detail.innerHTML = typeof idle === "function" ? idle() : (idle ?? "");
    onIdle?.(detail);
  };

  const open = async (cveId) => {
    selected = cveId;
    markSelection();
    detail.innerHTML = `<div class="spinner">Loading ${esc(cveId)}…</div>`;
    try {
      // apiBase(), not location.origin: the detail's outbound links must follow
      // <meta name="api-base"> when this directory is hosted apart from the API.
      detail.innerHTML = cveDetailHTML(await api(`/cves/${encodeURIComponent(cveId)}`),
                                       { apiBase: apiBase() });
    } catch (err) {
      // The pane says what is missing and the banner says why — an empty right pane with
      // a selected row on the left would read as "this CVE has no detail".
      detail.innerHTML = `<div class="empty">Could not load ${esc(cveId)}.</div>`;
      showBanner(`Could not load ${cveId}: ${err.message}`);
    }
  };

  list.addEventListener("click", (event) => {
    const row = event.target.closest(".crow[data-cve-id]");
    if (row) select(row.dataset.cveId);
  });
  // Keyboard parity: the rows are focusable options, so Enter/Space must open them too.
  list.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const row = event.target.closest?.(".crow[data-cve-id]");
    if (!row) return;
    event.preventDefault();
    select(row.dataset.cveId);
  });

  const render = (cveId) => (cveId ? open(cveId) : showIdle());

  /* Selection and the URL move together, in both directions: picking a row pushes ?cve=,
   * and Back pops it — so the browser's history is the console's navigation history. */
  function select(cveId) {
    history.pushState({ cve: cveId ?? null }, "",
                      urlWithSelection(location.href, cveId));
    return render(cveId);
  }

  addEventListener("popstate", () => render(selectionFromUrl(location.search)));

  return {
    /**
     * Replace the shown rows; keeps the current selection's detail in the right pane.
     * `empty` lets a tab say why its list is empty — "type to search" and "nothing matches
     * this filter" are different states and an empty pane should not conflate them.
     */
    show(next, { empty: emptyText } = {}) {
      rows = next ?? [];
      empty = emptyText;
      paint();
      markSelection();
    },
    /** Open the ?cve= deep link if there is one, otherwise the tab's own overview. */
    start() {
      return render(selectionFromUrl(location.search));
    },
    /**
     * Re-paint the idle pane in place, for overview data that arrives after the pane has
     * already been shown. Writes no history entry (nothing navigated) and does nothing
     * while a CVE is selected — the detail belongs to the selection, not to the tab.
     */
    refreshIdle() {
      if (selected === null) showIdle();
    },
    select,
  };
}

/* The workbench over the split-pane skeleton every archetype-A page ships (see any of
 * console/index.html, kev.html, products.html). The element ids are the skeleton's own
 * contract — pinned by tests/test_serve_console.py — so the three tabs name them once
 * here rather than repeating the same four lookups each. */
export function mountWorkbench(options) {
  return workbench({
    ...options,
    header: document.getElementById("list-header"),
    list: document.getElementById("list"),
    count: document.getElementById("list-count"),
    detail: document.getElementById("detail"),
  });
}
