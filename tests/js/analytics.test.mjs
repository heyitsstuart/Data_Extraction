/* Unit tests for the Analytics tab (issue 157).
 *
 * Archetype B — a full-width document — folding the three retired charting dashboards
 * (severity trends, weaknesses, vendors) plus the two readings the earlier tabs carried
 * here rather than dropped: patch-reference availability by year (#154 left it when the
 * KEV worklist retired remediation.html) and the attack-vector distribution (#156 left it
 * when Methodology retired methodology.html).
 *
 * Every rule lives in analytics.js as a pure function — how a mart folds into a ranking,
 * what a chart's shape is, which cohort wears the neutral, what each reading cannot tell
 * you — so all of it is testable without a browser. What is left in analytics.html is DOM
 * plumbing (the year picker's listener, innerHTML, ECharts init), which per issue 138's
 * standing decision is verified by hand in a real browser rather than automated.
 *
 * The severity trend itself is NOT tested here: it is the shell's (tests/js/shell.test.mjs),
 * shared with the Console overview, and this tab only chooses to show all of it.
 *
 * Run: node --test tests/js/*.test.mjs — or the whole repo's suite with pytest, which
 * drives these too (tests/test_serve_console.py).
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  trendYears, cweRanking, productRanking, vectorRanking, patchByYear,
  rankingOption, patchOption, partialYearNote, documentHTML,
} from "../../src/serve/dashboards/console/analytics.js";
import { LIMITATIONS, limitationsHTML }
  from "../../src/serve/dashboards/console/methodology.js";

const INK = { surface: "#141414", muted: "#898781", secondary: "#c3c2b7", grid: "#2c2c2a" };
const BASE = { grid: { left: 8 }, legend: { top: 0 }, xAxis: {}, yAxis: {}, tooltip: {} };

// ------------------------------------------------------------------- the year the CWE cut

test("the years offered are the publication years the catalog has, newest first", () => {
  // Derived from the severity-trend rows the page already fetched rather than from a
  // second call: the trend mart is one row per (year, month, severity), so it carries
  // every publication year in the snapshot.
  const rows = [
    { year: 2024, month: 1 }, { year: 2026, month: 3 }, { year: 2024, month: 7 },
    { year: 2025, month: 12 },
  ];
  assert.deepEqual(trendYears(rows), [2026, 2025, 2024]);
});

test("no trend rows is no year picker, not a picker with nothing in it", () => {
  assert.deepEqual(trendYears([]), []);
  assert.deepEqual(trendYears(null), []);
});

test("a year still accumulating in this snapshot says so, in the snapshot's own frame", () => {
  // The trap the Top-25 sets: the newest publication year is ranked against full years
  // elsewhere on the page. Whether it is partial is decided by the newest CVE the SNAPSHOT
  // carries — never by the reader's clock, which says nothing about this data.
  const note = partialYearNote(2026, "2026-07-21");
  assert.match(note, /2026/);
  assert.match(note, /2026-07-21/);
  assert.match(note, /partial|still/i);
  // An earlier year is complete as far as this snapshot is concerned; a mark it does not
  // publish is no basis for a claim either way.
  assert.equal(partialYearNote(2025, "2026-07-21"), "");
  assert.equal(partialYearNote(2026, null), "");
  assert.equal(partialYearNote(null, "2026-07-21"), "");
});

// ------------------------------------------------------------------------- the CWE ranking

const CWE_ITEMS = [
  { rank: 1, cwe_id: "CWE-79", cwe_name: "Cross-site Scripting", cve_count: 4210,
    kev_share: 0.0021, avg_epss_score: 0.0143, avg_base_score: 6.1 },
  { rank: 2, cwe_id: "NVD-CWE-noinfo", cwe_name: null, cve_count: 3800,
    kev_share: null, avg_epss_score: null, avg_base_score: null },
];

test("a CWE the MITRE catalog never named keeps its id rather than disappearing", () => {
  // weakness_mart LEFT JOINs cwe_dim so the coverage gap stays visible; the page must not
  // quietly drop the row or label it with an empty string.
  const ranked = cweRanking(CWE_ITEMS);
  assert.equal(ranked[0].label, "CWE-79 · Cross-site Scripting");
  assert.equal(ranked[1].label, "NVD-CWE-noinfo");
});

test("the CWE ranking keeps the server's order and its measures", () => {
  const ranked = cweRanking(CWE_ITEMS);
  assert.deepEqual(ranked.map((r) => r.value), [4210, 3800]);
  assert.match(ranked[0].detail, /4,210 CVEs/);
  assert.match(ranked[0].detail, /0\.2%/);        // KEV share
  assert.match(ranked[0].detail, /6\.1/);         // avg base score
});

test("a measure the mart left NULL prints as an em dash, never as a zero", () => {
  const [, unnamed] = cweRanking(CWE_ITEMS);
  assert.match(unnamed.detail, /KEV share —/);
  assert.match(unnamed.detail, /avg EPSS —/);
  assert.match(unnamed.detail, /avg score —/);
  assert.doesNotMatch(unnamed.detail, /0\.0%/);
});

test("nothing ranked is an empty ranking, not a chart of one blank bar", () => {
  assert.deepEqual(cweRanking([]), []);
  assert.deepEqual(cweRanking(null), []);
});

// -------------------------------------------------------------------- the product ranking

const VENDOR_ITEMS = [
  { vendor: "apache", product: "http_server", cve_count: 330, avg_base_score: 7.2,
    max_base_score: 10, ranged_cve_count: 180 },
  { vendor: "linux", product: "linux_kernel", cve_count: 14219, avg_base_score: null,
    max_base_score: null, ranged_cve_count: 0 },
];

test("a product is named by its vendor and product, as the dictionary spells them", () => {
  const ranked = productRanking(VENDOR_ITEMS);
  assert.equal(ranked[0].label, "apache / http_server");
  assert.equal(ranked[0].value, 330);
  assert.match(ranked[0].detail, /330 CVEs/);
  assert.match(ranked[0].detail, /180 with version windows/);
});

test("a product with no scored CVE still ranks, on the count it does have", () => {
  // vendor_risk_mart's avg/max drop NULL headline scores automatically, so a product whose
  // CVEs NVD has not scored has a real count and no score — it must not be excluded.
  const [, kernel] = productRanking(VENDOR_ITEMS);
  assert.equal(kernel.value, 14219);
  assert.match(kernel.detail, /avg score —/);
  assert.match(kernel.detail, /max —/);
});

// --------------------------------------------------------------------- the attack vectors

const EXPLOITABILITY = [
  { attack_vector: "NETWORK", is_analyzed: true, has_patch_ref: true, cve_count: 100 },
  { attack_vector: "NETWORK", is_analyzed: true, has_patch_ref: false, cve_count: 60 },
  { attack_vector: "NETWORK", is_analyzed: false, has_patch_ref: false, cve_count: 40 },
  { attack_vector: "LOCAL", is_analyzed: true, has_patch_ref: true, cve_count: 30 },
  { attack_vector: null, is_analyzed: false, has_patch_ref: false, cve_count: 500 },
];

test("the vectors are summed per vector and ranked by volume", () => {
  const ranked = vectorRanking(EXPLOITABILITY);
  assert.deepEqual(ranked.map((r) => r.value), [500, 200, 30]);
  assert.deepEqual(ranked.map((r) => r.label),
                   ["No headline CVSS", "NETWORK", "LOCAL"]);
});

test("the cohort with no CVSS is labelled and wears the neutral, never a series hue", () => {
  // attack_vector is NULL exactly when NVD published no Primary CVSS. That is a coverage
  // gap, not a fifth kind of attack — the console's standing rule for absence.
  const [gap, network] = vectorRanking(EXPLOITABILITY);
  assert.equal(gap.neutral, true);
  assert.equal(network.neutral, false);
});

test("the patch share is measured over the CVEs whose patch flag is actually known", () => {
  // 100 of 200 NETWORK CVEs carry a patch reference.
  const network = vectorRanking(EXPLOITABILITY).find((r) => r.label === "NETWORK");
  assert.match(network.detail, /patch-reference share 50\.0%/);
  // And the analysis caveat rides with it: reference tags are only assigned during NVD's
  // own analysis phase, so an un-analysed CVE cannot carry one at all (20% of NETWORK).
  assert.match(network.detail, /20\.0% not analysed/);
});

test("a patch flag the API did not send is unknown, and is not counted as 'no patch'", () => {
  const ranked = vectorRanking([
    { attack_vector: "NETWORK", is_analyzed: true, has_patch_ref: true, cve_count: 10 },
    { attack_vector: "NETWORK", is_analyzed: true, cve_count: 90 },
  ]);
  // 10 of the 10 CVEs whose flag is known have a patch reference. Reading the missing flag
  // as false would report 10% and accuse 90 CVEs of something nobody measured.
  assert.match(ranked[0].detail, /patch-reference share 100\.0%/);
  assert.equal(ranked[0].value, 100, "the unknown rows still count toward the volume");
});

// --------------------------------------------------------- patch availability by year

const REMEDIATION = [
  { year: 2024, has_patch_ref: true, cve_count: 10 },
  { year: 2024, has_patch_ref: false, cve_count: 5 },
  { year: 2024, has_patch_ref: true, cve_count: 3 },     // a second (severity, advisory) cohort
  { year: 2025, has_patch_ref: false, cve_count: 7 },
];

test("patch availability folds the remediation cohorts to one bar per year", () => {
  const { labels, series } = patchByYear(REMEDIATION);
  assert.deepEqual(labels, ["2024", "2025"]);
  assert.deepEqual(series.find((s) => s.key === "with").data, [13, 0]);
  assert.deepEqual(series.find((s) => s.key === "without").data, [5, 7]);
});

test("years run oldest to newest and a year with no rows is simply absent", () => {
  const { labels } = patchByYear([
    { year: 2026, has_patch_ref: true, cve_count: 1 },
    { year: 1999, has_patch_ref: true, cve_count: 1 },
  ]);
  assert.deepEqual(labels, ["1999", "2026"]);
});

test("an unknown patch flag becomes its own labelled band, not a silent 'without'", () => {
  const { series } = patchByYear([
    { year: 2024, has_patch_ref: true, cve_count: 4 },
    { year: 2024, cve_count: 6 },
  ]);
  const unknown = series.find((s) => s.key === "unknown");
  assert.ok(unknown, "a cohort nobody measured must not be merged into 'no patch reference'");
  assert.deepEqual(unknown.data, [6]);
  assert.match(unknown.name, /not recorded|unknown/i);
});

test("the unknown band is absent entirely when every flag was recorded", () => {
  // The warehouse's own has_patch_ref is COALESCEd to FALSE, so this is the normal case:
  // an always-zero third band would be a legend entry standing for nothing.
  const { series } = patchByYear(REMEDIATION);
  assert.deepEqual(series.map((s) => s.key), ["with", "without"]);
});

test("nothing to fold is an empty chart, not a bar of zeroes", () => {
  assert.deepEqual(patchByYear([]).labels, []);
  assert.deepEqual(patchByYear(null).labels, []);
});

// ------------------------------------------------------------------------ the chart shapes

test("a ranking draws top-first for the reader and bottom-up for the axis", () => {
  // ECharts draws a category axis from the bottom, so the rows are reversed on the way in:
  // rank 1 must sit at the TOP of the bar chart, where a ranking is read from.
  const option = rankingOption(cweRanking(CWE_ITEMS), { base: BASE, ink: INK });
  assert.deepEqual(option.yAxis.data, ["NVD-CWE-noinfo", "CWE-79 · Cross-site Scripting"]);
  assert.deepEqual(option.series[0].data.map((d) => d.value), [3800, 4210]);
});

test("a ranking is one series, so it carries no legend and labels its bars directly", () => {
  const option = rankingOption(cweRanking(CWE_ITEMS), { base: BASE, ink: INK });
  assert.equal(option.legend.show, false);
  assert.equal(option.series[0].label.show, true);
  assert.equal(option.series[0].type, "bar");
  // Rounded data-end anchored to the baseline, thin mark (the mark spec).
  assert.deepEqual(option.series[0].itemStyle.borderRadius, [0, 4, 4, 0]);
  assert.equal(option.series[0].barMaxWidth, 14);
});

test("a ranking reserves exactly the width its labels are truncated to", () => {
  // The bug this pins, caught in a real browser: ECharts' `containLabel` reserves a gutter
  // from the MEASURED label boxes while `axisLabel.width` lets a label draw up to the full
  // width. The two disagree precisely when the longest label is truncated — so the CWE
  // ranking laid out correctly for one publication year and drew its labels off the left
  // edge of the panel for the next. The gutter is explicit, and it is derived from the same
  // number the labels are truncated to, so the two cannot disagree.
  const option = rankingOption(cweRanking(CWE_ITEMS),
                               { base: BASE, ink: INK, labelWidth: 200 });
  assert.equal(option.grid.containLabel, false);
  assert.equal(option.yAxis.axisLabel.width, 200);
  assert.ok(option.grid.left > 200, "the gutter must clear the labels it holds");
  // With containLabel off nothing measures the value axis into the grid either, so its
  // labels and its name need their room stated rather than assumed.
  assert.ok(option.grid.bottom > 8, "the value axis has no room for its own labels");
  assert.ok(option.grid.right > 8, "the direct value labels sit outside the bars");
});

test("the ranking takes its colour in, and the absence cohort takes the neutral", () => {
  const option = rankingOption(vectorRanking(EXPLOITABILITY),
                               { base: BASE, ink: INK, color: "#3987e5",
                                 neutral: "#898781" });
  // Reversed for the axis: LOCAL, NETWORK, then the no-CVSS cohort at the top.
  assert.deepEqual(option.series[0].data.map((d) => d.itemStyle.color),
                   ["#3987e5", "#3987e5", "#898781"]);
});

test("a bar's tooltip is the detail the fold computed, escaped", () => {
  const ranked = [{ label: "<script>", value: 1, detail: "1 CVE & counting" }];
  const html = rankingOption(ranked, { base: BASE, ink: INK }).tooltip.formatter(
    { dataIndex: 0 });
  assert.doesNotMatch(html, /<script>/);
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /1 CVE &amp; counting/);
});

test("patch availability stacks, because its two bands are parts of one whole", () => {
  // Unlike the severity trend (#148 finding 3), these cohorts are disjoint and DO sum to
  // the year's published CVEs — so a stack is the honest form here.
  const option = patchOption(patchByYear(REMEDIATION),
                             { base: BASE, ink: INK,
                               colors: { with: "#3987e5", without: "#d95926" } });
  assert.deepEqual(option.xAxis.data, ["2024", "2025"]);
  assert.equal(option.series.length, 2);
  for (const s of option.series) {
    assert.equal(s.type, "bar");
    assert.equal(s.stack, "patch");
    // The surface-coloured hairline between segments (the stacked-fill spacer).
    assert.equal(s.itemStyle.borderColor, INK.surface);
  }
  assert.deepEqual(option.legend.data,
                   option.series.map((s) => s.name), "two series always carry a legend");
});

// --------------------------------------------------------------------------- the document

const READY = {
  stats: { total_cves: 349051, unscored_count: 120000 },
  trend: { labels: ["2026-01"], series: [] },
  cwe: { year: 2026, items: CWE_ITEMS },
  vendors: VENDOR_ITEMS,
  remediation: REMEDIATION,
  exploitability: EXPLOITABILITY,
  years: [2026, 2025],
  maxPublishedDate: "2026-07-21",
  failed: {},
};

test("the document carries all five readings the retired dashboards held", () => {
  const html = documentHTML(READY);
  for (const heading of [/severity/i, /weakness/i, /product/i, /patch/i, /attack vector/i]) {
    assert.match(html, heading);
  }
});

test("every chart gets its frame only once there is something to draw into it", () => {
  // ECharts initialises against a live element, and an empty 300px box reads as "no data"
  // rather than as "not yet" — the rule the Console overview set.
  const empty = documentHTML({ failed: {} });
  for (const id of ["trend-chart", "cwe-chart", "product-chart", "patch-chart",
                    "vector-chart"]) {
    assert.doesNotMatch(empty, new RegExp(`id="${id}"`), id);
    assert.match(documentHTML(READY), new RegExp(`id="${id}"`), id);
  }
});

test("a call that landed and returned nothing says so, not with an empty plot", () => {
  // /aggregates/cwe-top-25 documents this state outright: a year with no rows is an empty
  // list, never an error. An empty chart frame would be the silent blank the whole banner
  // contract exists to prevent — and it must not read as "loading" either, since it landed.
  const html = documentHTML({ ...READY, cwe: { year: 2031, items: [] }, vendors: [] });
  assert.doesNotMatch(html, /id="cwe-chart"/);
  assert.doesNotMatch(html, /id="product-chart"/);
  assert.match(html, /No CVE published in 2031 carries a CWE mapping/);
  assert.match(html, /No CVE in this snapshot carries CPE product data/);
  assert.doesNotMatch(html, /Loading the weakness ranking/);
});

test("a panel with no data yet says loading; one whose call failed says so", () => {
  assert.match(documentHTML({ failed: {} }), /Loading the severity trend/);
  const failed = documentHTML({ failed: {
    trend: true, cwe: true, vendors: true, remediation: true, exploitability: true } });
  assert.match(failed, /could not be loaded/);
  assert.doesNotMatch(failed, /Loading the severity trend/);
});

test("the trend carries the unscored backlog callout it inherits from #148", () => {
  assert.match(documentHTML(READY), /34\.4%/);
  assert.match(documentHTML(READY), /coverage backlog/);
});

test("the Top-25 states the year it ranked, whether or not a picker was built", () => {
  // The year comes back on the response, so the ranking can always name its own cut even
  // when the call that would have populated the picker failed.
  assert.match(documentHTML(READY), /2026/);
  const noPicker = documentHTML({ ...READY, years: [], failed: { trend: true } });
  assert.match(noPicker, /2026/);
  assert.doesNotMatch(noPicker, /<select/);
});

test("the year picker offers every year and marks the one being shown", () => {
  const html = documentHTML(READY);
  assert.match(html, /<select[^>]*id="cwe-year"/);
  assert.match(html, /<option value="2026" selected>2026<\/option>/);
  assert.match(html, /<option value="2025">2025<\/option>/);
});

test("each reading states what it cannot tell you, and points at the tab that owns it", () => {
  const html = documentHTML(READY);
  // The three proxies the other tabs documented: the CPE coverage gap under the product
  // ranking, and the patch-reference proxy under both patch readings.
  assert.match(html, /methodology\.html/);
  assert.match(html, /CPE|product data/i);
  assert.match(html, /proxy|reference NVD tagged|no patch reference means/i);
});

test("every caveat lands on a Methodology limitation that exists and is addressable", () => {
  // The cross-tab seam, checked in the one place both sides can be read: Analytics draws
  // readings whose prose Methodology owns, and on a document that long a link has to land
  // on the paragraph rather than the top of the page. A limitation renamed or dropped there
  // would otherwise leave these links pointing at nothing, silently.
  const ids = new Set(LIMITATIONS.map((item) => item.id));
  const linked = [...documentHTML(READY).matchAll(/methodology\.html#([\w-]+)/g)]
    .map((m) => m[1]);
  assert.ok(linked.length, "the Analytics tab links to no Methodology limitation");
  const rendered = limitationsHTML({ failed: {} });
  for (const id of linked) {
    assert.ok(ids.has(id), `no Methodology limitation is called ${id}`);
    assert.match(rendered, new RegExp(`id="${id}"`), `${id} is not addressable`);
  }
});
