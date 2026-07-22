/* The Products tab's own rules (issue 155, "is my version affected?" — issues 127/138).
 *
 * The shell (#152) already owns everything structural — the split pane, the row, the shared
 * detail, the filter-relative chips, the deep link — so what lives here is only what makes a
 * *product lookup* different from the other two workbench tabs:
 *
 *   the version window   the signature reading: why this CVE is in your list. The four
 *                        bounds are carried verbatim by product_lookup_mart (#118) and
 *                        evaluated per request by /products/lookup, so the row states the
 *                        same four bounds the coverage test used
 *   the fold             the mart's grain is (vendor, product, cve_id, window), and the left
 *                        pane is a list of CVEs — so a CVE affecting three ranges of one
 *                        product is one row carrying three windows, not three rows
 *   the ranking          the endpoint serves cve_id order, which orders nothing for an
 *                        operator asking what to fix first
 *   the coverage gap     a product with no rows is "nothing known", never "not affected"
 *
 * Two things this module deliberately does NOT do. It never decides whether a version is
 * covered — that is /products/lookup's job, done in Python where version comparison can be
 * numeric-aware, and re-deciding it here would put the same rule in two layers. And it never
 * chips ransomware: the lookup mart has no such column, and reading a field that does not
 * exist would render an absence as a "no" (the pipeline's null-not-sentinel rule).
 *
 * All value-in / value-out — the page (products.html) does the fetching and the DOM writes.
 */

import { esc } from "../common.js";
import { DIMENSIONS, cveRowHTML, chipHTML, epssMeterHTML, kpiRowHTML, panelHTML,
         pendingHTML, num } from "./shell.js";

/* CPE's wildcard version token, as the mart stores it (the serve layer's _ANY_VERSION). */
const ANY_VERSION = "ANY";

/* The four range bounds, paired with the comparison each one states. The excluding bounds
 * are the boundary values that are NOT covered, which is exactly what > and < say — so the
 * row's notation and the endpoint's coverage test are the same statement. */
const BOUNDS = [
  ["version_start_including", "≥"],
  ["version_start_excluding", ">"],
  ["version_end_including", "≤"],
  ["version_end_excluding", "<"],
];

/**
 * One mart row's affected-version window, in the notation the tab's legend explains.
 *
 * A row with any range bound is a range and reads as the bounds it actually carries — an
 * absent bound is stated by its absence, never as a 0 or an infinity nobody recorded. A row
 * with none is a single CPE: the wildcard affects the whole product, anything else is pinned
 * to the exact token it names, and a row with no version token at all claims neither.
 */
export function versionWindowText(row) {
  const parts = BOUNDS
    .filter(([key]) => row[key] !== null && row[key] !== undefined)
    .map(([key, operator]) => `${operator} ${row[key]}`);
  if (parts.length) return parts.join(", ");
  if (row.version === ANY_VERSION) return "all versions";
  return row.version === null || row.version === undefined
    ? "version not recorded"
    : `pinned ${row.version}`;
}

/* The worklist ordering of #146 minus the ransomware key this mart has no column for:
 * known-exploited first (the binary "being used right now" signal), then EPSS, then the CVSS
 * base score, then the id as the tiebreak that makes the order stable.
 *
 * A measure the snapshot never recorded sorts *below* a real zero rather than being read as
 * one: -1 is outside EPSS's and CVSS's ranges, so an unscored CVE lands last in its cohort
 * while staying in the list. It is still affected — the coverage gap is the mart's, not the
 * product's. */
const dangerKey = (row) => [
  row.is_kev === true ? 0 : 1,
  -(row.epss_score ?? -1),
  -(row.base_score ?? -1),
];

function byDanger(a, b) {
  const [ka, kb] = [dangerKey(a), dangerKey(b)];
  for (let i = 0; i < ka.length; i += 1) {
    if (ka[i] !== kb[i]) return ka[i] - kb[i];
  }
  return String(a.cve_id).localeCompare(String(b.cve_id));
}

/**
 * The lookup's mart rows as a ranked list of CVEs, each carrying its version windows.
 *
 * The fold is what makes the left pane an affected-CVE list rather than an affected-window
 * list: two rows with the same cve_id would both select, and both highlight, the one detail
 * the right pane can show. Windows that read identically are stated once — the grain also
 * separates rows by their pinned `version` token, and printing the same range twice would
 * present a storage detail as two different answers.
 *
 * The folded row keeps the first mart row's fields (the signals are folded off cve_fact, so
 * they are identical for every window of one CVE) and adds `windows`. Read the windows off
 * `windows`, never by calling versionWindowText() on a folded row — that would see only the
 * first one.
 */
export function affectedRows(items) {
  const byCve = new Map();
  for (const item of items ?? []) {
    const text = versionWindowText(item);
    const existing = byCve.get(item.cve_id);
    if (!existing) byCve.set(item.cve_id, { ...item, windows: [text] });
    else if (!existing.windows.includes(text)) existing.windows.push(text);
  }
  return [...byCve.values()].sort(byDanger);
}

/* --------------------------------------------------------------------------- the row */

/**
 * The row's evidence line: which versions this CVE affects, and how likely it is exploited.
 *
 * The 470px navigator has room for a reading, not an inventory, so past `max` windows the
 * remainder is *counted* rather than dropped — the row never understates what it matched.
 * The EPSS meter rides after, as it does on the Console feed, because "which versions" and
 * "how urgent" are both wanted here and the window alone would not rank anything.
 *
 * Two is the measured fit, not a round number: at design D's 470px a third full range chip
 * ran under the meter beside it (apache / http server in a real browser, where one CVE
 * carries 117 windows). The count is what keeps that honest — the row says how many more it
 * matched, and the version box is how you ask which of them covers you.
 *
 * There is no description on this line: product_lookup_mart carries none (its grain is the
 * product, not the CVE text), and the shared detail in the right pane is where the prose is.
 */
export function productEvidenceHTML(row, { max = 2 } = {}) {
  const windows = row.windows ?? [versionWindowText(row)];
  const rest = windows.length - max;
  return `<span class="vwins">` +
    windows.slice(0, max).map((w) => `<span class="vwin">${esc(w)}</span>`).join("") +
    (rest > 0 ? `<span class="vmore">+${rest} more</span>` : "") +
    `</span>` + epssMeterHTML(row.epss_score);
}

/** The shell's row with this tab's evidence line — same identity line as every other tab. */
export const productRow = (row, options = {}) =>
  cveRowHTML(row, { ...options, evidence: productEvidenceHTML(row) });

/* The shell's signal dimensions minus ransomware, which product_lookup_mart has no column
 * for. Taking KEV / patch / severity from the shell rather than restating them is what keeps
 * a product row and a feed row the same reading of the same flags — including that they stay
 * filter-relative, so a product whose every CVE is known-exploited says so once above the
 * list instead of on every row (#148 finding 4). */
export const PRODUCT_DIMENSIONS =
  DIMENSIONS.filter((dimension) => dimension.key !== "ransomware");

/* ------------------------------------------------------------------ the two questions */

/**
 * What this lookup answered, as one sentence.
 *
 * A blank version box and a filled one ask genuinely different questions — "everything that
 * ever affected this product" versus "what covers what I am running" — and a count with no
 * statement of which one it answers is a number an operator can act wrongly on.
 *
 * Returns HTML, not text: the vendor, product and version are user input (they arrive from
 * the query string), so they are escaped here and the page writes this with innerHTML.
 */
export function lookupSummary({ vendor, product, version } = {}, rows = []) {
  if (!vendor || !product) return "";
  const name = `${esc(vendor)} / ${esc(product)}`;
  const at = version ? `version ${esc(version)}` : "any version";
  const count = rows?.length ?? 0;
  if (!count) return `No CVE in this snapshot affects ${name} at ${at}.`;
  const subject = count === 1 ? "1 CVE" : `${num(count)} CVEs`;
  if (version) {
    return `${subject} ${count === 1 ? "affects" : "affect"} ${name} at ${at}.`;
  }
  return `${subject} ${count === 1 ? "has" : "have"} ever affected ${name}, at ${at}.`;
}

/* How many affected CVEs a product can have before an unbounded lookup is refused.
 *
 * Measured, not guessed: /products/lookup serves the mart's whole window grain, and
 * linux / linux_kernel is 157,661 rows — a 58 MB response taking 15 seconds, which the tab
 * would spend blank and then spend again laying out 14,219 rows. apache / http server, a
 * large product by any normal reading, is 330.
 *
 * The cap is in CVEs because that is what /products/suggest already knows per product
 * (`cve_count` on the row the user picked), so the size is known BEFORE the fetch — no
 * request is made to discover that the request was a bad idea. Rows run several per CVE, so
 * the wire cost of a lookup at the cap is a few megabytes, not tens.
 */
export const BROAD_PRODUCT_CVES = 2000;

/**
 * Why an unbounded lookup of this product is refused, or "" to go ahead.
 *
 * Refusing beats truncating. The endpoint serves cve_id order, so a capped lookup would be
 * the alphabetically-first CVEs of a product — a wrong answer to "is my version affected"
 * wearing the shape of a right one. Saying so instead turns the tab's own purpose into the
 * remedy: a version is exactly what makes this question answerable.
 *
 * An unknown count (null) is not a reason to refuse — the guard states what it knows, and
 * knows nothing about a product /products/suggest did not return.
 */
export function broadProductNote({ product, version } = {}, cveCount = null) {
  if (version || cveCount === null || cveCount === undefined) return "";
  if (cveCount <= BROAD_PRODUCT_CVES) return "";
  return `${esc(product)} has ${num(cveCount)} affected CVEs in this snapshot — too many ` +
    `to load at once. Enter the version you are running above, and this becomes the ` +
    `question this tab is for: which of them cover it.`;
}

/**
 * The KPI tiles: the cohorts an operator would act on differently.
 *
 * Every count is of what is KNOWN — a NULL flag is unknown and is counted neither as a yes
 * nor as a no — and "No patch reference" owns its proxy in the label, exactly as the KEV
 * worklist's does: the absence of a reference is not proof no patch exists.
 */
export function productKpiTiles(rows) {
  const count = (predicate) => num((rows ?? []).filter(predicate).length);
  return [
    { label: "Affected CVEs", value: num(rows?.length ?? 0), hint: "in this snapshot" },
    { label: "Known exploited", value: count((r) => r.is_kev === true), hint: "CISA KEV" },
    { label: "No patch reference", value: count((r) => r.has_patch_ref === false),
      hint: "nothing published to apply" },
  ];
}

/* ------------------------------------------------------------------- the suggestions */

/**
 * The autocomplete list over /products/suggest.
 *
 * The endpoint ranks by cve_count descending — the product the user probably means first —
 * so each row shows the count that ordering is built on, rather than leaving the order
 * looking arbitrary. A product with no KEV CVEs is a real count of an empty cohort and wears
 * no chip: the absence says it, the way the shell's signal chips do.
 *
 * Both names ride on the row because /products/lookup needs both, and free text typed in the
 * box cannot be looked up at all — picking a suggestion is what turns a guess at a name into
 * the canonical (vendor, product) pair the mart is keyed by.
 */
export function suggestListHTML(items, { active = -1 } = {}) {
  if (!items?.length) {
    return `<div class="empty">No product matches that name in this snapshot.</div>`;
  }
  return items.map((item, i) =>
    `<div class="srow" role="option" tabindex="-1" ` +
    `data-vendor="${esc(item.vendor ?? "")}" data-product="${esc(item.product ?? "")}" ` +
    `aria-selected="${i === active ? "true" : "false"}">` +
    `<span class="sname">${esc(item.product ?? "")}` +
    `<span class="svendor">${esc(item.vendor ?? "")}</span></span>` +
    (item.kev_cve_count ? chipHTML({ text: `KEV ${item.kev_cve_count}`, cls: "kev" }) : "") +
    `<span class="scount num">${esc(num(item.cve_count))}</span>` +
    `</div>`).join("");
}

/* --------------------------------------------------------------------- the deep link */

/* The three parameters this tab owns. The shell owns ?cve= on the same URL (map requirement
 * 1), so each side reads and writes only its own keys and preserves the rest — otherwise a
 * shared link would lose half of itself the first time either one moved. */
const QUERY_KEYS = ["vendor", "product", "version"];

/** The product query a URL names, with an absent or blank parameter as null. */
export function queryFromUrl(search) {
  const params = new URLSearchParams(search);
  return Object.fromEntries(QUERY_KEYS.map((key) =>
    [key, params.get(key)?.trim() || null]));
}

/** `href` with this tab's parameters set to `query` — blank ones removed, not emptied. */
export function urlWithQuery(href, query) {
  const url = new URL(href);
  for (const key of QUERY_KEYS) {
    const value = query?.[key];
    if (value === null || value === undefined || value === "") url.searchParams.delete(key);
    else url.searchParams.set(key, value);
  }
  return url.href;
}

/* --------------------------------------------------------------------- the idle pane */

/* How to read the signature column. This is notation, not data — the four bounds and the two
 * single-CPE forms are versionWindowText()'s own vocabulary — so unlike the KEV worklist's
 * band legend it is not read back off the rows: there is no second layer to disagree with. */
const NOTATION = [
  ["≥ 2.0, < 2.5", "a range: every version from 2.0 up to but not including 2.5"],
  ["all versions", "the CPE names no version — every version of the product is affected"],
  ["pinned 1.2.3", "the CPE names exactly one version, and only that one is affected"],
];

const notationPanel = () => panelHTML(
  "Reading a version window",
  "What the second line of each row means. The bounds are the ones NVD published for that " +
  "CVE, and they are what the lookup tested your version against.",
  `<table class="data"><tbody>` +
  NOTATION.map(([form, meaning]) =>
    `<tr><td class="mono">${esc(form)}</td><td>${esc(meaning)}</td></tr>`).join("") +
  `</tbody></table>`);

/* The tab's one dangerous failure mode, stated whether or not a product has been chosen: a
 * large share of CVEs carry no affected-product data at all, and those can never appear here
 * however carefully you spell the name. Unstated, an empty list reads as a clean bill of
 * health. The share is deliberately not a number here — no mart measures it, and inventing
 * one in the frontend would be a figure with nothing behind it. */
const coveragePanel = () => panelHTML(
  "What this list cannot tell you",
  "",
  `<p>Only CVEs that NVD published affected-product (CPE) data for can appear here, and a ` +
  `large share of this catalog has no affected-product data at all. An empty list means ` +
  `<b>nothing known</b>, not <b>not affected</b> — and a product named slightly differently ` +
  `by its vendor is a different product to the lookup, so try the suggestions before ` +
  `concluding you are clear.</p>`);

/**
 * The right pane while nothing is selected.
 *
 * Before a product is chosen it is the question and how to ask it; after, the KPI tiles over
 * whatever the lookup returned. A slice that FAILED says so where its data would have been
 * rather than showing an empty box that reads as "this product has no CVEs" (the failure
 * itself is on the shared banner, map requirement 2).
 */
export function productIdleHTML({ query = {}, rows = null, failed = {}, note = "" } = {}) {
  if (!query.vendor || !query.product) {
    return panelHTML(
      "Is my version affected?",
      "Search for a product above — the suggestions come from the CVEs in this snapshot, " +
      "so what you can pick is what can be answered.",
      `<p>Leave the version box empty to see every CVE that has ever affected the product. ` +
      `Fill it in to see only the CVEs whose published version window covers what you are ` +
      `actually running.</p>`) + notationPanel() + coveragePanel();
  }
  // Three states where the tiles would go, never conflated: refused as too broad (already
  // escaped by broadProductNote), counted, or still to arrive / failed.
  const body = note ? `<div class="empty">${note}</div>`
    : rows ? kpiRowHTML(productKpiTiles(rows))
      : pendingHTML("the affected-CVE list", failed.lookup);
  return panelHTML(`${query.vendor} / ${query.product}`,
                   query.version
                     ? `CVEs whose affected-version window covers ${query.version}.`
                     : "Every CVE that has ever affected this product, at any version.",
                   body) + notationPanel() + coveragePanel();
}
