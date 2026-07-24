/* Unit tests for the Console tab's overview (issue 153).
 *
 * The overview is the right pane when nothing is selected: the KPI row, the multi-line
 * severity trend, and the KEV teaser. Everything with a rule in it lives in overview.js as
 * a pure function — what the KPIs measure, how the trend folds months and fills gaps, what
 * the chart's shape is, what the feed says it is suppressing — so all of it is testable
 * without a browser. What is left in index.html is DOM plumbing (listeners, innerHTML,
 * ECharts init), which per issue 138's standing decision is verified by hand in a real
 * browser rather than automated.
 *
 * Run: node --test tests/js/*.test.mjs — or the whole repo's suite with pytest, which
 * drives these too (tests/test_serve_console.py).
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  kpiTiles, anomalyNote, overviewHTML, TREND_MONTHS,
} from "../../src/serve/dashboards/console/overview.js";

const STATS = {
  total_cves: 349051, critical_count: 30000, high_count: 90000, medium_count: 100000,
  low_count: 9051, unscored_count: 120000, kev_count: 1644, kev_overdue_count: 1638,
  kev_unpatched_count: 980, patch_reference_share: 0.4212, scored_coverage_share: 0.6563,
  secondary_only_count: 117900, no_score_anywhere_count: 2100,
};

const tile = (label) => kpiTiles(STATS).find((t) => t.label === label);

// ------------------------------------------------------------------------- the KPI row

test("the KEV headline is the unpatched backlog, not the overdue count (#146)", () => {
  // "Overdue" is true of 1638 of 1644 KEV CVEs — a KPI that is always red says nothing.
  // The movable backlog is the one that can actually go down.
  assert.equal(tile("KEV, no patch ref").value, "980");
  assert.equal(kpiTiles(STATS).find((t) => /overdue/i.test(t.label)), undefined);
});

test("the KPI labels own the proxy and the coverage gap", () => {
  // has_patch_ref is absence-of-a-reference, not absence-of-a-patch; and "Unscored" is a
  // coverage gap, so neither may be stated as a bare number with no qualification.
  assert.match(tile("KEV, no patch ref").label + tile("KEV, no patch ref").hint,
               /patch ref/i);
  assert.equal(tile("Unscored").hint, "no headline CVSS");
});

test("the unscored tile is paired with the part of it nobody scored (issue 158)", () => {
  // "Unscored" alone invited the reading that 120,000 CVEs carry no risk information.
  // The second tile is the honest subset — and the two sit next to each other so they
  // read as a breakdown, not as two unrelated counts.
  assert.equal(tile("No score anywhere").value, "2,100");
  const labels = kpiTiles(STATS).map((t) => t.label);
  assert.equal(labels.indexOf("No score anywhere"), labels.indexOf("Unscored") + 1);
  // A snapshot predating the column prints an em dash, never a zero.
  assert.equal(
    kpiTiles({ total_cves: 3, no_score_anywhere_count: null })
      .find((t) => t.label === "No score anywhere").value, "—");
});

test("a measure the snapshot never had prints as an em dash, never as zero", () => {
  const sparse = kpiTiles({ total_cves: 3, kev_unpatched_count: null,
                            patch_reference_share: null });
  assert.equal(sparse.find((t) => t.label === "KEV, no patch ref").value, "—");
  assert.equal(sparse.find((t) => t.label === "Patch-reference share").value, "—");
});

test("no stats yet is no tiles — the pane says loading rather than inventing a row", () => {
  assert.deepEqual(kpiTiles(null), []);
});

// ---------------------------------------------------------------- the suppression note

test("the feed states the mass-modify days it is not showing (#144)", () => {
  const note = anomalyNote([{ day: "2026-06-16", modified_count: 200000 },
                            { day: "2026-06-17", modified_count: 137102 }]);
  assert.match(note, /2 mass-modification days are suppressed/);
  assert.match(note, /337,102/);
  assert.match(note, /2026-06-16, 2026-06-17/);
  // And what survives the suppression, so the drop is never mistaken for a deletion.
  assert.match(note, /remain in search/);
});

test("one day reads as one day, and no days says nothing at all", () => {
  assert.match(anomalyNote([{ day: "2026-06-16", modified_count: 9 }]),
               /1 mass-modification day is suppressed/);
  assert.equal(anomalyNote([]), "");
  assert.equal(anomalyNote(undefined), "");
});

// ---------------------------------------------------------------------- the whole pane

test("the pane paints before its data lands, and says which part is still coming", () => {
  const html = overviewHTML({});
  assert.match(html, /Loading the catalog KPIs/);
  assert.match(html, /Loading the KEV teaser/);
  assert.match(html, /Loading the severity trend/);
  // No chart frame until there is something to draw — an empty 300px box reads as "no
  // data" rather than "not yet".
  assert.doesNotMatch(html, /id="sev-chart"/);
  // A folded trend (the shell's trendSeries, tested there) is all the pane needs to decide
  // there is something to draw into.
  assert.match(overviewHTML({ trend: { labels: ["2026-01"], series: [] } }),
               /id="sev-chart"/);
});

test("a panel whose call failed says so instead of reading as an empty result", () => {
  const html = overviewHTML({ failed: { stats: true, kev: true, trend: true } });
  assert.match(html, /could not be loaded/);
  assert.doesNotMatch(html, /Loading the catalog KPIs/);
  assert.doesNotMatch(html, /Loading the severity trend/);
});

test("the teaser uses the wide row form and links on to the full worklist", () => {
  const html = overviewHTML({ stats: STATS, kev: [
    { cve_id: "CVE-2021-44228", base_severity: "CRITICAL", base_score: 10,
      epss_score: 0.97, is_kev: true, known_ransomware_use: true },
    { cve_id: "CVE-2017-0144", base_severity: "HIGH", base_score: 8.1,
      epss_score: 0.94, is_kev: true, known_ransomware_use: false },
  ] });
  assert.match(html, /class="wrow"/);
  assert.ok(html.includes("CVE-2021-44228") && html.includes("CVE-2017-0144"));
  assert.match(html, /href="kev\.html"/);
  // Every teaser row is KEV, so the KEV chip is demoted to the header rather than repeated
  // — the filter-relative rule the shell already owns, applying here unchanged. Demoted,
  // not dropped: a list that renders only the rows would delete the statement instead.
  assert.match(html, /class="lhead">.*Every row.*KEV/s);
  assert.doesNotMatch(html.split('class="wrow"').slice(1).join(""), />KEV</);
});

test("the pane escapes what it prints — the KPI text passes through third-party values", () => {
  const html = overviewHTML({ kev: [{ cve_id: "CVE-2024-0001",
                                      description: "<script>alert(1)</script>" }] });
  assert.ok(!html.includes("<script>"));
});
