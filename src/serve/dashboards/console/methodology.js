/* The Methodology tab's own rules (issue 156, page inventory #148).
 *
 * Archetype B — a full-width document — and the one tab whose subject is the data itself:
 * where every number came from, how fresh it is, and what it cannot tell you. The other four
 * tabs answer questions about CVEs; this one answers questions about the answers.
 *
 * Its whole discipline is that nothing here is *written into the page*. A hosted console that
 * states its own provenance from a figure typed into the HTML is worse than one that states
 * nothing, because it will keep stating it long after it stopped being true. So:
 *
 *   the snapshot   id, build time and CVE count come from /health and /stats/headline
 *   the sources    each upstream feed's freshness mark comes from the manifest, and a source
 *                  the manifest publishes no mark for says exactly that
 *   the bundle     the downloadable marts come from /downloads, and the API-only carve-out
 *                  is the DIFFERENCE between the two lists rather than a restated rule
 *   the rule       the mass-re-stamp thresholds are printed off the response of the endpoint
 *                  that applied them (#144), not restated here where they could drift
 *
 * The one number this page derives from the reader's own clock is the snapshot's age. Every
 * other interval is measured inside the snapshot — against its build timestamp — because the
 * snapshot is the only frame in which all of these dates are consistent.
 *
 * And it states no freshness *verdict*. No refresh schedule is published anywhere in this
 * system, so "fresh" and "stale" would be thresholds invented in the frontend; the page shows
 * the age plainly and prominently instead, which is what "never silently misstate staleness"
 * actually asks for.
 *
 * All value-in / value-out — the page (methodology.html) does the fetching and the DOM writes.
 */

import { esc } from "../common.js";
import { kpiRowHTML, panelHTML, pendingHTML, num, pct } from "./shell.js";

const MS_PER_HOUR = 3600000;
const MS_PER_DAY = 86400000;

/** An ISO timestamp or date as epoch milliseconds, or null if it is not one. */
function instant(value) {
  if (value === null || value === undefined) return null;
  const t = Date.parse(value);
  return Number.isNaN(t) ? null : t;
}

/**
 * How long ago this snapshot was built, in the reader's own frame.
 *
 * Stated at the coarseness it is worth: hours for the first two days, days after that. A
 * reader's clock running slightly behind the build reads as "under an hour ago" rather than
 * as a negative age — a few minutes of clock skew is not news, and "-1 days ago" would read
 * as a broken page.
 */
export function snapshotAgeText(buildTimestamp, now = new Date()) {
  const built = instant(buildTimestamp);
  if (built === null) return "—";
  const elapsed = now.getTime() - built;
  if (elapsed < MS_PER_HOUR) return "under an hour ago";
  const hours = Math.floor(elapsed / MS_PER_HOUR);
  if (hours < 48) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  return `${Math.floor(elapsed / MS_PER_DAY)} days ago`;
}

/* The build timestamp, from whichever provenance call landed. Both carry it — the manifest
 * and the downloads index are two views of one snapshot — so a failed /health still leaves
 * every date on this page measured in the same frame. */
const buildTimestampOf = ({ health, index } = {}) =>
  health?.build_timestamp ?? index?.build_timestamp ?? null;

/* ------------------------------------------------------------------------- the sources
 *
 * Which feeds this warehouse is built from, and which manifest freshness mark (if any)
 * dates each one. The identity of a source is structural — it changes when the pipeline
 * gains a feed, not when data lands — so it is stated here; the dates are always the
 * snapshot's own.
 *
 * `mark: null` is a real answer, not a gap in this table: two of the five feeds have no
 * high-water mark in the manifest, so their age in a given snapshot is genuinely unknown,
 * and printing a blank cell would let that read as "current".
 */
export const SOURCES = [
  { name: "NVD CVE API", mark: "max_published_date",
    provides: "the CVE records themselves — description, CVSS, references, affected products",
    marked: "newest CVE publication date in this snapshot" },
  { name: "FIRST EPSS", mark: "epss_score_date",
    provides: "the daily exploit-prediction score and percentile behind every EPSS reading",
    marked: "newest EPSS scoring date in this snapshot" },
  { name: "CISA KEV", mark: "kev_catalog_date",
    provides: "the known-exploited catalog, its ransomware flag and its remediation deadlines",
    marked: "newest KEV entry date in this snapshot" },
  { name: "MITRE CWE", mark: null,
    provides: "the weakness names for the CWE ids NVD assigns", marked: null },
  { name: "NVD CPE dictionary", mark: null,
    provides: "the vendor and product names the Products tab searches", marked: null },
];

/** How far a freshness mark sits behind the build, in the snapshot's own frame. */
function markAgeText(source, date, buildTimestamp) {
  if (source.mark === null) return "no freshness mark is published for this source";
  if (date === null || date === undefined) return "not recorded in this snapshot";
  const built = instant(String(buildTimestamp ?? "").slice(0, 10));
  const dated = instant(date);
  if (built === null || dated === null) return "present in this snapshot";
  const days = Math.round((built - dated) / MS_PER_DAY);
  if (days <= 0) return "the day the snapshot was built";
  return days === 1 ? "1 day before the build" : `${days} days before the build`;
}

/**
 * The sources table: one row per upstream feed, dated by the snapshot's own marks.
 *
 * Every row is always present — a feed whose mark could not be read is a row that says so,
 * not a row that disappears — so the table is a statement about the pipeline rather than
 * about which calls happened to land.
 */
export function sourceRows(freshness, buildTimestamp) {
  return SOURCES.map((source) => {
    const date = source.mark === null ? null : (freshness?.[source.mark] ?? null);
    return { ...source, date, age: markAgeText(source, date, buildTimestamp) };
  });
}

/* -------------------------------------------------------------------------- the bundle */

/**
 * The downloads index folded to one row per mart, carrying each published format.
 *
 * The index lists a file per (mart, format); a reader wants the mart and then a choice of
 * format, so the fold is what makes this a table of *datasets* rather than of files. Sorted
 * by name because it is looked up by name — the index's own order is the mart registry's,
 * which means nothing to someone hunting for one table.
 */
export function bundleRows(index) {
  const byName = new Map();
  for (const dataset of index?.datasets ?? []) {
    const row = byName.get(dataset.name) ??
      { name: dataset.name, row_count: dataset.row_count, files: [] };
    row.files.push({ format: dataset.format, url: dataset.url });
    byName.set(dataset.name, row);
  }
  return [...byName.values()].sort((a, b) => String(a.name).localeCompare(String(b.name)));
}

/**
 * The marts the manifest carries that the downloads index does not offer.
 *
 * Derived from the difference rather than restated: the Layer-3 carve-out lives in
 * src/serve/bundle.py, and a page that named the excluded mart itself would be a second
 * copy of that decision, wrong the day the first one changes.
 */
export function apiOnlyDatasets(health, index) {
  if (!health?.datasets || !index?.datasets) return [];
  const published = new Set(index.datasets.map((d) => d.name));
  return [...new Set(health.datasets.map((d) => d.name))]
    .filter((name) => !published.has(name))
    .sort();
}

/**
 * Whether the two provenance calls landed on the same snapshot.
 *
 * They can genuinely differ: the API hot-swaps when a publish advances the `current`
 * pointer, so a page loading across that instant reads its manifest from one snapshot and
 * its file list from the next. Everywhere else that is invisible and harmless; on the one
 * page whose subject IS the provenance, quietly mixing two snapshots is the exact failure
 * this tab exists to prevent.
 */
export function snapshotMismatchNote(index, health) {
  const a = index?.snapshot_id;
  const b = health?.snapshot_id;
  if (!a || !b || a === b) return "";
  return `A new snapshot was published while this page was loading: the file list below is ` +
    `from ${a} and the manifest from ${b}. Reload for one consistent reading.`;
}

/* --------------------------------------------------------------------------- the tiles */

/** The three numbers a reader checks first: how old, how much, how much of it is public. */
export function provenanceTiles({ health, stats, index } = {}, now = new Date()) {
  const built = buildTimestampOf({ health, index });
  return [
    { label: "Snapshot built", value: snapshotAgeText(built, now),
      hint: built ?? "no build timestamp" },
    { label: "CVEs in this snapshot", value: num(stats?.total_cves),
      hint: "one row per CVE id" },
    { label: "Published datasets", value: num(index ? bundleRows(index).length : null),
      hint: "marts you can download whole" },
  ];
}

/* -------------------------------------------------------------- what the marts may be asked
 *
 * Two aggregate marts are read here for one figure each, and they are counted differently
 * for a reason worth stating once: whether a mart's groups are disjoint decides whether its
 * counts may be summed. Getting that wrong on a provenance page would be the page's own
 * first known limitation.
 */

/**
 * How many CVEs carry a Secondary (CNA or vendor) CVSS record — as a LOWER BOUND.
 *
 * `cvss_methodology_mart.cve_count` is a DISTINCT count within its CVSS version, so one CVE
 * scored under both v2.0 and v3.1 appears in two rows and a sum would count it twice. The
 * largest single version is the most that can be claimed without an intersection no mart
 * measures — so the sentence that uses this says "at least".
 */
export function secondaryScoredCves(rows) {
  const counts = (rows ?? [])
    .filter((r) => r.source_type === "Secondary")
    .map((r) => r.cve_count)
    .filter((n) => n !== null && n !== undefined);
  return counts.length ? Math.max(...counts) : null;
}

/**
 * A share as a whole percent, or null when there is no number to render.
 *
 * Whole, not `pct()`'s one decimal, because the only shares printed this way are rule
 * *thresholds* — "5%" is the cut, and "5.0%" would suggest a precision the threshold does
 * not have. Null rather than "NaN%" when the field is absent, so the caller can fall back
 * to saying the rule without its numbers instead of printing a broken one.
 */
function wholePercentText(share) {
  return typeof share === "number" && Number.isFinite(share)
    ? `${Math.round(share * 100)}%`
    : null;
}

/* What the two scorer types are, in the words a reader outside NVD's vocabulary needs. */
const SCORER_LABELS = {
  Primary: "NVD (Primary)",
  Secondary: "CNA or vendor (Secondary)",
};

/**
 * `cvss_methodology_mart` in the order the headline is chosen from.
 *
 * Newest CVSS version first, and the Primary scorer before the Secondary within it, because
 * that IS the headline preference (v4.0 → v3.1 → v3.0 → v2.0, Primary only) — the table then
 * reads top-down as "what a CVE is scored by if it has it". The version sort is textual on
 * purpose: "3.1" is a version token, not a number, and parsing it as one would put 3.10
 * below 3.9. An unknown scorer keeps its own name rather than being relabelled to nothing.
 */
export function scoringRows(items) {
  return [...(items ?? [])]
    .sort((a, b) => String(b.cvss_version).localeCompare(String(a.cvss_version)) ||
                    String(a.source_type).localeCompare(String(b.source_type)))
    .map((row) => ({ ...row, scorer: SCORER_LABELS[row.source_type] ?? row.source_type }));
}

/**
 * How much of the catalog NVD has not analysed, out of how much there is.
 *
 * `exploitability_mart` groups by (vector x analysed x exploit-ref x patch-ref) over
 * cve_fact — disjoint groups, one CVE in exactly one of them — so unlike the mart above
 * these counts do sum, and the total is the catalog.
 */
export function unanalyzedCves(rows) {
  if (!rows?.length) return null;
  let unanalyzed = 0;
  let total = 0;
  for (const row of rows) {
    // A group whose count did not arrive makes BOTH figures wrong — silently smaller —
    // and a share understated by an unknown amount is worse than no share at all. So the
    // whole reading is withheld rather than defaulted to zero, and the sentence that would
    // have carried it is simply not written (the null-not-sentinel rule, applied to a sum).
    if (row.cve_count === null || row.cve_count === undefined) return null;
    total += row.cve_count;
    if (row.is_analyzed === false) unanalyzed += row.cve_count;
  }
  return { unanalyzed, total };
}

/* ---------------------------------------------------------------------- the limitations
 *
 * The honest half of the page: every reading the console shows that means less than it
 * looks like it means. Each one states its rule in prose and then, where a mart measures it,
 * the figure — in that order, because the rule is the caveat and the number is only evidence
 * for it. A slice that failed therefore leaves a limitation *unquantified*, never absent:
 * `?? 0` on a missing measure would report a measured zero, which is the same lie the rest
 * of this console refuses (the null-not-sentinel rule, and kev.js's rankingNote before it).
 *
 * `text` returns paragraphs as plain strings; the renderer escapes them. Links live only in
 * the where-line, so the prose stays comparable to what a test can assert.
 */
export const LIMITATIONS = [
  {
    id: "unscored",
    title: "“Unscored by NVD” does not mean unscored",
    where: { label: "every severity chip, and the Console severity trend", href: "index.html" },
    needs: ["stats", "methodology"],
    text: ({ stats, methodology } = {}) => {
      const paragraphs = [
        "The headline severity and CVSS base score on every row of this console are NVD's " +
        "own Primary record. There is deliberately no fallback to a Secondary score, so a " +
        "CVE scored by its vendor or its CNA but not yet by NVD reads as “Unscored” " +
        "everywhere here — which is a statement about NVD's queue, not about the risk.",
      ];
      const unscored = stats?.unscored_count;
      const total = stats?.total_cves;
      if (unscored !== null && unscored !== undefined && total) {
        paragraphs.push(`${num(unscored)} of ${num(total)} CVEs — ${pct(unscored / total)} ` +
          `of this snapshot — carry no NVD headline score.`);
      }
      const secondary = secondaryScoredCves(methodology);
      if (secondary !== null) {
        paragraphs.push(`Secondary scores are not missing from the warehouse: at least ` +
          `${num(secondary)} CVEs carry one. What no mart here measures is the overlap — ` +
          `how many of the unscored are among them — so the gap is real and unquantified, ` +
          `and modelling those scores as a headline is tracked as its own pipeline change.`);
      } else {
        paragraphs.push("Secondary scores are stored in the warehouse but are never used " +
          "as the headline; modelling them is tracked as its own pipeline change.");
      }
      return paragraphs;
    },
  },
  {
    id: "patch",
    title: "“No patch reference” is a proxy, not a verdict",
    where: { label: "the KEV worklist's backlog headline", href: "kev.html" },
    needs: ["stats", "exploitability"],
    text: ({ stats, exploitability } = {}) => {
      const paragraphs = [
        "It means this CVE carries no reference that NVD tagged as a patch — never that no " +
        "fix exists. It breaks in two ways: a vendor can ship a fix NVD never links, and " +
        "reference tags are only assigned during NVD's own analysis phase, so a CVE it has " +
        "not analysed cannot carry a patch tag at all.",
      ];
      const analysis = unanalyzedCves(exploitability);
      if (analysis && analysis.total) {
        paragraphs.push(`${pct(analysis.unanalyzed / analysis.total)} of this catalog — ` +
          `${num(analysis.unanalyzed)} CVEs — has not been analysed by NVD, so its patch ` +
          `and exploit tags are absent by process rather than by fact.`);
      }
      if (stats?.kev_unpatched_count !== null && stats?.kev_unpatched_count !== undefined &&
          stats?.kev_count) {
        paragraphs.push(`The console headlines this measure once, on the KEV worklist: ` +
          `${num(stats.kev_unpatched_count)} of ${num(stats.kev_count)} known-exploited ` +
          `CVEs have no patch reference. Read it as the backlog worth checking, not as a ` +
          `count of unfixable vulnerabilities.`);
      }
      return paragraphs;
    },
  },
  {
    id: "changes",
    title: "Nothing here knows what changed",
    where: { label: "the Console feed's “Active & dangerous” strand", href: "index.html" },
    text: () => [
      "The pipeline captures each CVE as it is now, not a history of its edits. So " +
      "“recently active” means only that the record's last-modified date falls inside the " +
      "window — a corrected typo and a new CVSS score are indistinguishable from here, and " +
      "the feed says a record moved, never that it got worse.",
      "Capturing real change history would mean ingesting NVD's change-history feed or " +
      "diffing snapshot against snapshot. Both are pipeline work, and both are out of scope " +
      "for this console; the last-modified date is the honest discriminator available today.",
    ],
  },
  {
    id: "restamps",
    title: "Mass re-stamp days are suppressed from the activity feed",
    where: { label: "the Console feed's “Active & dangerous” strand", href: "index.html" },
    needs: ["activity"],
    text: ({ activity } = {}) => {
      const paragraphs = [
        "NVD periodically re-stamps most of the catalog at once. Left in, a single such day " +
        "buries every genuinely-active CVE under hundreds of thousands of untouched ones, " +
        "so those days are excluded from that one feed — and only from it. The rows stay " +
        "in search, in the KEV worklist, in the severity counts and on their own detail. " +
        "The window the feed looks back over is a trailing one, measured when the warehouse " +
        "was last rebuilt rather than when you opened this page.",
        // The event the rule exists for, stated whether or not it is still inside the
        // window. It is history — it cannot stop being true the way a freshness mark can —
        // and without it "no day is being suppressed" reads as a rule with no cause.
        "The rule exists because of a real event: on 2026-06-16 and 17 NVD re-stamped " +
        "roughly 96% of the catalog across two days, which made a feed of recently-modified " +
        "CVEs unreadable. Those two days have since fallen out of the trailing window — the " +
        "rule stays because the event is the kind that recurs, and it is written to " +
        "recognise the shape rather than those dates.",
      ];
      // Printed off the endpoint's own response, so the two thresholds exist in one place
      // (src/serve/aggregates.py) and this description cannot drift from the rule applied.
      // Both halves have to be readable for the sentence to be worth writing: a rule stated
      // with one number missing describes a test nobody applies.
      const share = wholePercentText(activity?.anomaly_rule?.catalog_share);
      const factor = activity?.anomaly_rule?.median_factor;
      if (share !== null && factor !== null && factor !== undefined) {
        paragraphs.push(`A day qualifies only when it passes both tests: more than ` +
          `${num(factor)}× the window's median daily modification count — unlike the rest ` +
          `of the window — and at least ${share} of the whole catalog, a scale no amount of ` +
          `individual curation reaches. One test alone would call a busy Tuesday a reindex.`);
      } else {
        paragraphs.push("A day qualifies only when it is both unlike the rest of the " +
          "window and large against the whole catalog; the two thresholds belong to the " +
          "endpoint that applies them and are shown here when it reports them.");
      }
      const days = activity?.anomaly_days;
      if (days?.length) {
        paragraphs.push(`Suppressed in this snapshot's window: ` +
          days.map((d) => `${d.day} (${num(d.modified_count)} CVEs re-stamped)`).join(", ") +
          `. A genuine edit made on one of those days is collateral of this — the accepted ` +
          `cost of a feed that is otherwise unreadable.`);
      } else if (days) {
        paragraphs.push("No day in this snapshot's window meets both tests, so nothing is " +
          "being suppressed from the feed right now.");
      }
      return paragraphs;
    },
  },
  {
    id: "bands",
    title: "An EPSS band is coarser than the score behind it",
    where: { label: "the KEV worklist's ranking", href: "kev.html" },
    text: () => [
      "The KEV worklist ranks on a four-step band rather than on the probability itself, " +
      "because EPSS puts a large block of known-exploited CVEs at exactly 1.000 and " +
      "ranking on the raw score lines that wall up in CVE-id order. Two rows wearing the " +
      "same band can therefore differ substantially, and the band is what is compared.",
      "The percent printed beside a band is a displayed reading, not the measurement: it is " +
      "capped at 99%, because the model never promises certainty, and floored at “<1%”, so " +
      "a real but tiny probability still reads as present rather than as nothing. The exact " +
      "probability is on the row's own tooltip and in the CVE detail. The band boundaries " +
      "live in the warehouse; the range each band actually spans is printed on the KEV " +
      "worklist, read off the rows it is describing.",
    ],
  },
  {
    id: "coverage",
    title: "A product lookup can only see CVEs with product data",
    where: { label: "the Products tab", href: "products.html" },
    text: () => [
      "Affected-product answers come from the CPE data NVD published for a CVE, and a large " +
      "share of this catalog has none at all. A product lookup that returns nothing means " +
      "nothing is known, never that you are not affected — and a product a vendor names " +
      "slightly differently is a different product to the lookup.",
      "No mart measures that share, so no percentage is quoted for it here: a figure " +
      "invented in the frontend would have nothing behind it.",
    ],
  },
];

/* ------------------------------------------------------------------------ the rendering */

const trHTML = (cells) => `<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`;

/** A table, with a head row when the columns are worth naming; cells arrive as markup. */
function tableHTML(headings, bodyRows, extraClass = "") {
  const head = headings
    ? `<thead><tr>${headings.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead>`
    : "";
  return `<table class="data${extraClass ? ` ${extraClass}` : ""}">` +
    `${head}<tbody>${bodyRows.map(trHTML).join("")}</tbody></table>`;
}

/** A panel's body, or what it says while it has none (still loading vs could not load). */
const bodyOrPending = (value, what, failed, render) =>
  value ? render(value) : pendingHTML(what, failed);

function snapshotPanelHTML({ health, stats, index, failed = {}, now }) {
  const mismatch = snapshotMismatchNote(index, health);
  // `kv`: two columns of their own width, not a full-width table with a chasm down the
  // middle — this one is read as three labelled facts, not scanned as a column.
  const identity = () => tableHTML(null, [
    ["Snapshot id", `<span class="mono">${esc(health.snapshot_id ?? "—")}</span>`],
    ["Built", `<span class="mono">${esc(health.build_timestamp ?? "—")}</span>`],
    ["API status", esc(health.status ?? "—")],
  ], "kv");
  // The tiles always paint (a value nobody sent is an em dash), so a call that FAILED has
  // to say so beside them — otherwise "—" reads as a measure the snapshot does not carry.
  const body = (mismatch ? `<p class="docnote">${esc(mismatch)}</p>` : "") +
    kpiRowHTML(provenanceTiles({ health, stats, index }, now)) +
    (failed.stats ? pendingHTML("the catalog totals", true) : "") +
    bodyOrPending(health, "the snapshot manifest", failed.health, identity);
  return panelHTML(
    "This snapshot",
    "Every figure on this page is read from the API when the page loads — none of it is " +
    "written into the page, so it cannot go on claiming something that stopped being true.",
    body);
}

function sourcesPanelHTML({ health, index, failed = {} }) {
  // The manifest is the primary reading; the downloads index carries the same marks, so a
  // failed /health still leaves the table dated rather than blank.
  const freshness = health?.high_water_marks ?? index?.freshness ?? null;
  const built = buildTimestampOf({ health, index });
  const body = bodyOrPending(freshness, "the freshness marks", failed.health, () =>
    tableHTML(["Source", "What it contributes", "Newest record", "Age in this snapshot"],
              sourceRows(freshness, built).map((source) => [
                esc(source.name),
                esc(source.provides),
                `<span class="mono">${esc(source.date ?? "—")}</span>`,
                `<span class="muted">${esc(source.age)}</span>`,
              ])));
  return panelHTML(
    "Where the data comes from",
    "A freshness mark is the newest record of that kind present in the snapshot — not when " +
    "the feed was last fetched. A quiet source and a stale one look the same here, which is " +
    "why the age is measured against the build rather than presented as a verdict.",
    body);
}

const LINEAGE = [
  ["Bronze", "each upstream response stored as it arrived, never edited in place"],
  ["Silver", "one typed, de-duplicated row per record, with the feeds joined by CVE id"],
  ["Gold", "the star: one fact row per CVE plus the date, CVSS, weakness and product " +
          "dimensions around it"],
  ["Marts", "one table per reading — the severity trend, the KEV worklist, the product " +
           "lookup — each rebuilt with the warehouse"],
  ["Snapshot", "the whole serving warehouse copied under an immutable id, with every mart " +
              "also exported as Parquet and CSV"],
  ["This API", "opens that snapshot read-only and serves it; it has no path to the live " +
              "warehouse at all, so what you read can never be half-rebuilt"],
];

const lineagePanelHTML = () => panelHTML(
  "How a number reaches this page",
  "Six steps, and the last one is why the console can be read while the pipeline is running.",
  tableHTML(["Stage", "What it holds"],
            LINEAGE.map(([stage, holds]) => [`<b>${esc(stage)}</b>`, esc(holds)])) +
  `<p class="callout">Each published snapshot keeps its own id, and that id is what every ` +
  `response is cached against — so a page showing one snapshot's numbers is showing all of ` +
  `them from that snapshot, and the moment a new one is published the whole console moves ` +
  `to it together.</p>`);

/* The scoring composition, carried here from the retired methodology dashboard (#138's
 * page): the mart named for this tab belongs on this tab. It arrives as a table rather than
 * as that page's grouped bar chart — this document states what the numbers are and Analytics
 * (#157) is where readings are drawn — and it is the evidence under the first limitation
 * below, which is what makes it worth a panel at all. */
const scoringPanelHTML = ({ methodology, failed = {} }) => panelHTML(
  "How this catalog was scored",
  "The headline severity and score on every row of this console are NVD's own (Primary) " +
  "record, preferring the newest CVSS version a CVE carries. Secondary records — a CNA's " +
  "or a vendor's own score — are stored, and are shown here, but are never promoted to the " +
  "headline.",
  bodyOrPending(methodology, "the CVSS scoring coverage", failed.methodology, () =>
    tableHTML(["CVSS version", "Scorer", "CVEs", "Score records", "Average base score"],
              scoringRows(methodology).map((row) => [
                `<span class="mono">${esc(row.cvss_version ?? "—")}</span>`,
                esc(row.scorer ?? "—"),
                `<span class="num">${esc(num(row.cve_count))}</span>`,
                `<span class="num">${esc(num(row.score_count))}</span>`,
                `<span class="num">${esc(row.avg_base_score ?? "—")}</span>`,
              ])) +
    `<p class="callout">These CVE counts do not add up to the catalog: a CVE scored under ` +
    `two CVSS versions is counted once in each of its rows, and one scored by nobody ` +
    `appears in none of them.</p>`));

/* No failure key: the downloads index is boot()'s own fetch — the one every console page
 * makes before it renders anything — so it cannot fail *while this document exists*. If it
 * does, boot raises the banner and never calls the page's render at all, which is the right
 * outcome for a provenance document that could not reach the provenance. The pending state
 * below is therefore only the moment before the first paint. */
function bundlePanelHTML({ health, index }) {
  const apiOnly = apiOnlyDatasets(health, index);
  const body = bodyOrPending(index, "the downloads index", false, () =>
    tableHTML(["Dataset", "Rows", "Download"],
              bundleRows(index).map((row) => [
                `<span class="mono">${esc(row.name)}</span>`,
                `<span class="num">${esc(num(row.row_count))}</span>`,
                row.files.map((file) =>
                  `<a href="${esc(file.url ?? "")}">${esc(file.format)}</a>`).join(" · "),
              ])) +
    (apiOnly.length
      ? `<p class="callout">Not downloadable: ` +
        apiOnly.map((name) => `<span class="mono">${esc(name)}</span>`).join(", ") +
        `. The per-CVE catalog is one row per CVE — too large to ship to a browser — so it ` +
        `is served through the API only, which is why the console reads CVE detail from ` +
        `<span class="mono">/cves/{id}</span> rather than from a file.</p>`
      : ""));
  return panelHTML(
    "Published datasets",
    "Every mart behind this console, downloadable whole. These are the same tables the tabs " +
    "read — nothing is aggregated on the way to a chart that you cannot recompute here.",
    body);
}

/**
 * The known-limitations section: one panel each, prose first and the figure as evidence.
 *
 * `needs` is what makes a missing figure legible. Without it a limitation that could not
 * load its measure reads exactly like one nothing measures — and this is the page where
 * that distinction is the whole point — so a slice that failed is named here, once, under
 * the prose that would have carried it (the shared failure contract, #152: the banner says
 * what went wrong and the place the data belonged says what is missing).
 */
export function limitationsHTML(data = {}) {
  const failed = data.failed ?? {};
  return LIMITATIONS.map((item) => {
    const missing = (item.needs ?? []).filter((key) => failed[key]);
    const note = missing.length
      ? `<p class="lwhere">The figures under this one could not be loaded — see the ` +
        `banner above. What it says still holds.</p>`
      : "";
    // Each limitation is addressable by its own id: the Analytics tab (#157) draws readings
    // these caveats qualify and links each chart at the paragraph that owns it, which on a
    // document this long has to land on the paragraph rather than the top of the page.
    return panelHTML(item.title, "",
      `<p class="lwhere">Seen on <a href="${esc(item.where.href)}">` +
      `${esc(item.where.label)}</a>.</p>` +
      item.text(data).map((paragraph) => `<p>${esc(paragraph)}</p>`).join("") + note,
      { id: item.id });
  }).join("");
}

/**
 * The whole document, repainted as each call lands.
 *
 * One function rather than four mounted regions: the page is small, every panel is a pure
 * function of the state, and repainting all of it means a late-landing call can never leave
 * two panels describing different states of the same snapshot.
 */
export function documentHTML(state = {}) {
  return snapshotPanelHTML(state) +
    sourcesPanelHTML(state) +
    lineagePanelHTML() +
    scoringPanelHTML(state) +
    bundlePanelHTML(state) +
    panelHTML("What this data cannot tell you",
      "Each of these is a reading the console shows that means less than it looks like it " +
      "means. They are here in full rather than as footnotes, because a caveat nobody can " +
      "find is not a caveat.", "") +
    limitationsHTML(state);
}
