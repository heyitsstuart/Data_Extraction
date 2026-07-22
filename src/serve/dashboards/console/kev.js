/* The KEV worklist tab's own rules (issue 154, ranking and framing decided in #146).
 *
 * The shell (#152) already owns everything structural — the split pane, the row, the shared
 * detail, the filter-relative chips, the deep link — so what lives here is only what makes
 * a *worklist* row different from a feed row: it has to explain its own position.
 *
 *   the EPSS band   the second ranking key, shown as the word for the mart's ordinal plus a
 *                   whole percent, so a row near the top says why it is there
 *   the deadline    demoted to neutral per-row context: being past a CISA due date is true
 *                   of 99.6% of this catalog, so as an alarm it cries wolf (#146)
 *   the backlog     the headline is unpatched KEV — the part of the list that can move
 *
 * Two things this module deliberately does NOT do. It never buckets a probability: the band
 * boundaries are an ordinal column in kev_deadline_mart and only the words for them live
 * here (#146 — the boundaries in one layer, the words in the other, neither restating the
 * other). And it never chips "KEV": the mart is known-exploited by construction and carries
 * no is_kev column, so the constant dimension #148's finding 4 would demote is stated as the
 * list's own count instead of inferred from a field that does not exist.
 *
 * All value-in / value-out — the page (kev.html) does the fetching and the DOM writes.
 */

import { esc } from "../common.js";
import { DIMENSIONS, cveRowHTML, chipHTML, kpiRowHTML, panelHTML, pendingHTML, num, pct }
  from "./shell.js";

/* The words for kev_deadline_mart's ordinal epss_band, most probable first. The cut points
 * are NOT here; they are in marts.sql, where the ordinal is computed once. */
const BAND_LABELS = { 3: "VERY HIGH", 2: "HIGH", 1: "MODERATE", 0: "LOW" };

/** The word for an ordinal EPSS band, or null when the CVE has no EPSS at all. */
export const bandLabel = (band) =>
  band === null || band === undefined ? null : (BAND_LABELS[band] ?? null);

/**
 * An EPSS probability as a whole percent.
 *
 * Capped below certainty: ~180 KEV CVEs score 1.000 and "100%" would read as a promise the
 * model does not make. Floored above nothing on the EPSS meter's own rule — a real but tiny
 * probability stays visible as present, while a true zero is a real zero and is not inflated
 * into one. A CVE the EPSS feed never scored prints the em dash, never 0%.
 */
export function epssPercentText(score) {
  if (score === null || score === undefined) return "—";
  const whole = Math.round(score * 100);
  if (whole >= 100) return "99%";
  if (whole === 0 && score > 0) return "<1%";
  return `${whole}%`;
}

/* The band, as a signal dimension so the shell's filter-relative machinery applies to it
 * unchanged: it varies across the whole worklist and is chipped per row, and a filter that
 * leaves one band showing demotes the word to the list header. The *value* compared across
 * rows is the ordinal, never the probability — otherwise every row would differ and nothing
 * could ever be demoted. The percent is not part of the chip for the same reason: it rides
 * beside it in the row, exactly as the CVSS score rides beside the severity chip (#146). */
const bandDimension = {
  key: "epss", slot: "epss",
  read: (row) => row.epss_band ?? null,
  chip: (band) => {
    const label = bandLabel(band);
    // No band chips nothing: "unscored" is not the bottom band, and the row still says so
    // where the number goes.
    return label === null ? null : { text: label, cls: `band b${band}` };
  },
};

/* The worklist's signal dimensions: the shell's own, minus KEV, plus the band. Taking
 * ransomware / patch / severity from the shell rather than restating them is what keeps a
 * worklist row and a feed row the *same* reading of the same flags — including the rule
 * that a flag the API did not send chips nothing. */
export const KEV_DIMENSIONS = [
  ...DIMENSIONS.filter((dimension) => dimension.key !== "kev"),
  bandDimension,
];

/* How coarse a deadline distance is worth stating. Days while a deadline is something you
 * could still meet, months for a season, years past that — floored rather than rounded, so
 * "3 years and 11 months" reads as 3y and the row never overstates its own age. */
function span(days) {
  if (days >= 365) return `${Math.floor(days / 365)}y`;
  if (days >= 30) return `${Math.floor(days / 30)}mo`;
  return `${days}d`;
}

/**
 * The CISA deadline as neutral per-row context (#146 retired it as a KPI).
 *
 * Relative to the snapshot's rebuild, which is when the mart computed days_until_due — the
 * manifest's build timestamp is what says "as of when". A KEV entry CISA gave no due date
 * says so, rather than reading as due now.
 */
export function dueText({ days_until_due: days } = {}) {
  if (days === null || days === undefined) return "no CISA due date";
  if (days === 0) return "due today";
  return days < 0 ? `due ${span(-days)} ago` : `due in ${span(days)}`;
}

/**
 * The worklist row's evidence line: why this row ranks here, and when it was due.
 *
 * Takes the row's chips because the band chip among them may already have been demoted to
 * the list header — in a single-band list the row shows the percent alone, and the word is
 * stated once above the list instead of 400 times inside it.
 */
export function kevEvidenceHTML(row, chips = []) {
  const band = chips.filter((c) => c.slot === "epss").map(chipHTML).join("");
  // The rounded percent is a reading, not the measurement: it is capped at 99% and floored
  // at <1%, so the row carries the probability itself on the number's title — the same way
  // the Console feed's meter does. Nothing the console shows is the only place a value can
  // be read at full precision (the detail pane prints it to three decimals).
  const exact = row.epss_score === null || row.epss_score === undefined
    ? "" : ` title="EPSS ${row.epss_score.toFixed(5)}"`;
  // The literal word EPSS: this row already wears a severity chip, and "HIGH" has to say
  // which of the two scales it is speaking on.
  return `<span class="epssband"><span class="muted">EPSS</span>${band}` +
    `<b class="num pctv"${exact}>${epssPercentText(row.epss_score)}</b></span>` +
    `<span class="due muted">${esc(dueText(row))}</span>`;
}

/** The shell's row with this tab's evidence line — same identity line as every other tab. */
export const kevRow = (row, options = {}) =>
  cveRowHTML(row, { ...options, evidence: kevEvidenceHTML(row, options.chips) });

/* ------------------------------------------------------------------------ the idle pane */

/**
 * The band legend: what the words on the rows mean, in the terms of the served rows.
 *
 * The observed range per band is read off the data rather than restated from the mart's cut
 * points — one boundary written in two layers is the drift #146 refused — so this cannot
 * disagree with the bucketing it is describing. Bands with no rows are omitted: a legend
 * entry for a band nothing is in explains nothing.
 */
export function bandLegend(rows) {
  const groups = new Map();
  for (const row of rows ?? []) {
    const band = row.epss_band ?? null;
    const group = groups.get(band) ?? { band, count: 0, low: null, high: null };
    group.count += 1;
    if (row.epss_score !== null && row.epss_score !== undefined) {
      group.low = group.low === null ? row.epss_score : Math.min(group.low, row.epss_score);
      group.high = group.high === null ? row.epss_score : Math.max(group.high, row.epss_score);
    }
    groups.set(band, group);
  }
  // Descending by band, with the no-EPSS cohort last — the order the ranking puts them in.
  return [...groups.values()]
    .sort((a, b) => (b.band ?? -1) - (a.band ?? -1))
    .map((g) => ({
      band: g.band,
      label: bandLabel(g.band) ?? "No EPSS",
      count: g.count,
      range: g.low === null ? null
        : `${epssPercentText(g.low)}–${epssPercentText(g.high)}`,
    }));
}

/** The worklist's headline: the part of the backlog that can actually move (#146). */
export function kevHeadline(stats) {
  if (!stats) return "";
  const { kev_count: total, kev_unpatched_count: unpatched } = stats;
  if (total === null || total === undefined ||
      unpatched === null || unpatched === undefined) {
    return "";
  }
  return `${num(unpatched)} of ${num(total)} known-exploited CVEs have no patch ` +
    `reference — the backlog that can actually move.`;
}

/**
 * The KPI tiles.
 *
 * The catalog-wide counts come from headline_stats_mart, which counted them over the whole
 * warehouse; the ransomware count comes from the rows, because the worklist *is* the whole
 * KEV mart and no measure for it exists upstream. A NULL flag is unknown and is not counted
 * as a yes — the shell's rule, applied to a total.
 */
export function kevKpiTiles(stats, rows) {
  if (!stats) return [];
  const tiles = [
    { label: "Known exploited", value: num(stats.kev_count), hint: "CISA KEV catalog" },
    // The label owns the proxy, as the Console's does: this is a missing *reference*.
    { label: "No patch reference", value: num(stats.kev_unpatched_count),
      hint: "the movable backlog" },
  ];
  // Deliberately no overdue tile. Issue 146 retired "overdue" AS A KPI — it is true of
  // 99.6% of this catalog — and a tile is a KPI whatever its hint says. The share appears
  // once, in the prose below that explains why the deadline is not the ranking.
  if (rows) {
    tiles.push({
      label: "Ransomware-linked",
      value: num(rows.filter((r) => r.known_ransomware_use === true).length),
      hint: "weaponized now — ranked first",
    });
  }
  return tiles;
}

/**
 * Why the list is in this order, and why the deadline is not what puts it there.
 *
 * This is the one place the overdue count is stated (issue 146 retired it as a KPI), and
 * only when the mart actually counted it: a missing measure leaves the sentence saying
 * "almost every entry", never a `?? 0` that would report a catalog 0.0% past due.
 */
export function rankingNote(stats) {
  const order = "Ranked ransomware use first — the binary “weaponized right now” signal — " +
    "then the EPSS band, then the CVSS base score, then the CVE id.";
  const overdue = stats?.kev_overdue_count;
  const subject = stats?.kev_count && overdue !== null && overdue !== undefined
    ? `${pct(overdue / stats.kev_count)} of this catalog is`
    : "almost every entry here is";
  return `${order} The CISA deadline is deliberately not the ranking: ${subject} already ` +
    `past due, so ordering by it buries whatever is being exploited today under years of ` +
    `equally-late rows.`;
}

/**
 * The right pane while nothing is selected: what this worklist is, and how to read it.
 *
 * Same contract as the Console's overview — each slice paints as it lands, and a slice that
 * FAILED says so where its data would have been rather than showing an empty box that reads
 * as "no data" (the failure itself is on the shared banner, map requirement 2).
 *
 * kevHeadline() is deliberately NOT repeated here: the page paints it into the strip above
 * the list, where the ticket's header KPI belongs, and the same sentence twice on one screen
 * is not twice as much information.
 */
export function kevIdleHTML({ stats = null, rows = null, failed = {} } = {}) {
  const pending = (what, name) => pendingHTML(what, failed[name]);

  const kpis = stats
    ? kpiRowHTML(kevKpiTiles(stats, rows))
    : pending("the KEV KPIs", "stats");

  const legend = rows
    ? `<table class="data"><thead><tr><th>Band</th><th>CVEs</th>` +
      `<th>EPSS in this worklist</th></tr></thead><tbody>` +
      bandLegend(rows).map((b) =>
        `<tr><td>${chipHTML({ text: b.label, cls: b.band === null ? "none" : `band b${b.band}` })}` +
        `</td><td class="num">${esc(num(b.count))}</td>` +
        `<td class="num">${esc(b.range ?? "—")}</td></tr>`).join("") +
      `</tbody></table>`
    : pending("the worklist", "worklist");

  return panelHTML("KEV worklist", "CISA's known-exploited catalog, most dangerous first.",
                   kpis) +
    panelHTML("How this list is ordered", "", `<p>${esc(rankingNote(stats))}</p>`) +
    // The ranges are printed at the same whole percent the rows are, which is also why a
    // band's top and its successor's bottom can read as the same number: the cut is on the
    // probability, and two rows either side of it round to one displayed percent.
    panelHTML("EPSS bands",
              "The band a row wears is the ordinal the warehouse bucketed it into; the " +
              "range beside it is what that band spans in this worklist, at the whole " +
              "percents the rows themselves show.", legend);
}
