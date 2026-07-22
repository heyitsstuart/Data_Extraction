/* Unit tests for the KEV worklist tab's own rules (issue 154).
 *
 * The tab is the shell's split-pane workbench (#152) over /kev/deadlines under issue 146's
 * ransomware-first ranking. What is specific to it — and therefore tested here — is how a
 * worklist row explains its own position: the EPSS band as a word plus a whole percent, the
 * CISA deadline demoted to neutral context, and the unpatched-KEV backlog as the headline.
 *
 * Everything value-in / value-out, like the shell's primitives; the DOM plumbing that joins
 * them is verified by hand in a real browser (issue 138's no-browser-automation decision).
 *
 * Run: node --test tests/js/*.test.mjs — or pytest, which drives these too.
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  KEV_DIMENSIONS, bandLabel, epssPercentText, dueText, kevEvidenceHTML, kevRow,
  bandLegend, kevHeadline, kevKpiTiles, rankingNote, kevIdleHTML,
} from "../../src/serve/dashboards/console/kev.js";
import { relativeChips } from "../../src/serve/dashboards/console/shell.js";

/* A worklist row as /kev/deadlines serves it: kev_deadline_mart's columns. Note what is
 * NOT here — `is_kev`. The mart is KEV by construction, so the flag is not a column, and
 * the tab states "known-exploited" from the endpoint's contract instead of reading a field
 * that does not exist. */
const ROW = {
  cve_id: "CVE-2021-44228", base_severity: "CRITICAL", base_score: 10,
  epss_score: 0.944, epss_band: 3, known_ransomware_use: true, has_patch_ref: false,
  kev_due_date: "2021-12-24", days_until_due: -1095, is_overdue: true,
  vulnerability_name: "Apache Log4j2 RCE",
  short_description: "Log4j JNDI lookup allows remote code execution.",
};

const texts = (chips) => chips.map((c) => c.text);

// ------------------------------------------------------------------------- the EPSS band

test("the band's words live here and its boundaries do not", () => {
  // Issue 146 split the band deliberately: the cut points are an ordinal column in
  // kev_deadline_mart (so `ORDER BY epss_band DESC` IS the ranking) and the words for them
  // are the frontend's. Neither layer restates the other, so a probability never reaches
  // this module to be re-bucketed — only the ordinal the mart already decided.
  assert.deepEqual([3, 2, 1, 0].map(bandLabel),
                   ["VERY HIGH", "HIGH", "MODERATE", "LOW"]);
  assert.equal(bandLabel(null), null, "no EPSS is not a fifth band");
  assert.equal(bandLabel(undefined), null);
});

test("the percent is whole, capped below certainty and floored above nothing", () => {
  assert.equal(epssPercentText(0.93), "93%");
  assert.equal(epssPercentText(0.944), "94%");
  // Capped: EPSS scores of 1.000 are common at the top of this worklist, and "100%" would
  // read as a promise the model never makes.
  assert.equal(epssPercentText(1), "99%");
  assert.equal(epssPercentText(0.999), "99%");
  // Floored, on the meter's own rule: a real-but-tiny probability must stay visible as
  // present, while a true zero is a real zero and is not inflated into one.
  assert.equal(epssPercentText(0.004), "<1%");
  assert.equal(epssPercentText(0), "0%");
  assert.equal(epssPercentText(null), "—");
  assert.equal(epssPercentText(undefined), "—");
});

test("the band is a chipped dimension, so a constant band demotes to the list header", () => {
  const varied = relativeChips([ROW, { ...ROW, epss_band: 1 }], KEV_DIMENSIONS);
  assert.ok(texts(varied.rows[0]).includes("VERY HIGH"));
  assert.ok(texts(varied.rows[1]).includes("MODERATE"));

  const constant = relativeChips([ROW, { ...ROW, cve_id: "CVE-2017-0144" }], KEV_DIMENSIONS);
  assert.deepEqual(constant.rows, [[], []]);
  assert.ok(texts(constant.header).includes("VERY HIGH"),
            "a worklist filtered to one band states it once, not on every row");
});

test("a row with no EPSS chips no band, and says so where the number goes", () => {
  const none = { ...ROW, epss_score: null, epss_band: null };
  const { rows } = relativeChips([none, { ...ROW }], KEV_DIMENSIONS);
  assert.deepEqual(texts(rows[0]).filter((t) => t === "LOW"), [],
                   "an unscored row is not the bottom band");
  assert.match(kevEvidenceHTML(none, rows[0]), /EPSS<\/span>\s*<b[^>]*>—<\/b>/);
});

test("the worklist does not chip KEV — every row is, and no row carries the flag", () => {
  // The mart has no is_kev column, so reading one would be reading an absence. The tab
  // demotes "known exploited" to its row count instead (the header statement #154 asks
  // for), which is true of the endpoint rather than inferred from a missing field.
  assert.ok(!KEV_DIMENSIONS.some((d) => d.key === "kev"));
  const { rows, header } = relativeChips([ROW, { ...ROW, epss_band: 1 }], KEV_DIMENSIONS);
  for (const chips of rows) assert.ok(!texts(chips).includes("KEV"));
  assert.ok(!texts(header).includes("KEV"));
});

// --------------------------------------------------------------------------- the deadline

test("the deadline is neutral context, phrased at the coarseness it is known to", () => {
  // Issue 146 retired "overdue" as a KPI — it is true of 99.6% of the catalog — and kept it
  // as per-row context. Whole years and months, never a false precision, and never a claim
  // rounded up: 3 years and 11 months is "3y ago", not "4y ago".
  assert.equal(dueText({ days_until_due: -1095 }), "due 3y ago");
  assert.equal(dueText({ days_until_due: -1430 }), "due 3y ago");
  assert.equal(dueText({ days_until_due: -45 }), "due 1mo ago");
  assert.equal(dueText({ days_until_due: -3 }), "due 3d ago");
  assert.equal(dueText({ days_until_due: -1 }), "due 1d ago");
  assert.equal(dueText({ days_until_due: 0 }), "due today");
  assert.equal(dueText({ days_until_due: 12 }), "due in 12d");
  assert.equal(dueText({ days_until_due: 400 }), "due in 1y");
});

test("a KEV entry CISA gave no deadline says so rather than reading as due now", () => {
  assert.equal(dueText({ days_until_due: null, kev_due_date: null }), "no CISA due date");
  assert.equal(dueText({}), "no CISA due date");
});

test("an overdue row wears no alarm — the deadline never outranks the ranking", () => {
  const html = kevEvidenceHTML({ ...ROW, is_overdue: true }, []);
  assert.ok(html.includes("due 3y ago"));
  assert.doesNotMatch(html, /chip/, "the deadline is text, not a status chip");
  assert.match(html, /class="due muted"/, "and it is muted ink, never an alert colour");
});

// -------------------------------------------------------------------------------- the row

test("the row is the shell's, with the band and the deadline as its evidence line", () => {
  // The KEV row must not be a third row form: identity and verdict (rank, id, signals,
  // severity + CVSS) are design D's line one unchanged, and only the evidence line differs
  // from the Console feed's — where the EPSS meter is replaced by the band that is the
  // reason this row sits where it does.
  const chips = relativeChips([ROW, { ...ROW, epss_band: 0 }], KEV_DIMENSIONS).rows[0];
  const html = kevRow(ROW, { rank: 1, chips });
  assert.match(html, /class="crow"/, "same row form, so selection works identically");
  assert.match(html, /data-cve-id="CVE-2021-44228"/);
  assert.ok(html.includes("10.0"), "the CVSS base score still rides beside severity");
  assert.ok(html.includes("VERY HIGH") && html.includes("94%"));
  assert.ok(html.includes("due 3y ago"));
  assert.doesNotMatch(html, /class="meter"/, "the meter's place is taken, not doubled up");
});

test("the row falls back to CISA's own prose, which is all this mart carries", () => {
  // kev_deadline_mart has no `description` — the catalog's text lives one mart over — so
  // the shared row's second choice, short_description, is what a worklist row shows.
  assert.ok(kevRow(ROW, { rank: 1, chips: [] }).includes("Log4j JNDI lookup"));
});

test("row text from CISA's feed is escaped, never injected", () => {
  const html = kevRow({ cve_id: "CVE-2024-0001", short_description: "<script>x</script>" },
                      { rank: 1, chips: [] });
  assert.ok(!html.includes("<script>"));
});

// ------------------------------------------------------------------------- the band legend

test("the legend reads its ranges off the rows instead of restating the cut points", () => {
  // Restating 0.90 / 0.50 / 0.10 here would put the boundaries in two places, which is
  // exactly what issue 146 refused. Observed ranges are a reading of the served rows, so
  // they cannot drift from the mart that bucketed them.
  const rows = [
    { epss_band: 3, epss_score: 0.99 }, { epss_band: 3, epss_score: 0.91 },
    { epss_band: 1, epss_score: 0.42 },
    { epss_band: null, epss_score: null },
  ];
  const legend = bandLegend(rows);
  assert.deepEqual(legend.map((b) => b.label), ["VERY HIGH", "MODERATE", "No EPSS"]);
  assert.deepEqual(legend.map((b) => b.count), [2, 1, 1]);
  assert.equal(legend[0].range, "91%–99%");
  assert.equal(legend[1].range, "42%–42%");
  assert.equal(legend[2].range, null, "an absent score has no range to report");
});

test("the legend of an empty worklist claims nothing", () => {
  assert.deepEqual(bandLegend([]), []);
  assert.deepEqual(bandLegend(null), []);
});

// ------------------------------------------------------------------------------- the KPIs

test("the headline is the backlog that can move, not the one that cannot", () => {
  const line = kevHeadline({ kev_count: 1651, kev_unpatched_count: 986 });
  assert.ok(line.includes("986") && line.includes("1,651"));
  assert.ok(line.toLowerCase().includes("patch reference"),
            "and the label owns the proxy: it counts a missing reference, not a missing patch");
});

test("the headline states nothing when the KPI mart has not answered", () => {
  assert.equal(kevHeadline(null), "");
  assert.equal(kevHeadline({ kev_count: 1651, kev_unpatched_count: null }), "");
});

test("the KPI tiles count ransomware off the rows and the rest off the KPI mart", () => {
  const stats = { kev_count: 4, kev_unpatched_count: 3, kev_overdue_count: 4 };
  const rows = [ROW, { ...ROW, known_ransomware_use: false },
                { ...ROW, known_ransomware_use: null }, { ...ROW }];
  const tiles = kevKpiTiles(stats, rows);
  const by = Object.fromEntries(tiles.map((t) => [t.label, t.value]));
  assert.equal(by["Known exploited"], "4");
  assert.equal(by["No patch reference"], "3");
  // A NULL flag is unknown, never counted as a yes — the shell's rule, applied to a total.
  assert.equal(by["Ransomware-linked"], "2");
});

test("overdue is not a tile — issue 146 retired it as a KPI, hint or no hint", () => {
  // It is true of 99.6% of this catalog, so as a headline it cries wolf. A tile IS a
  // headline whatever caption sits under it; the share belongs in the prose that explains
  // why the deadline is not the ranking, and the Console tab's KPI row omits it too.
  const tiles = kevKpiTiles({ kev_count: 4, kev_unpatched_count: 3, kev_overdue_count: 4 },
                            [ROW]);
  assert.equal(tiles.find((t) => /overdue|due date/i.test(t.label)), undefined);
});

test("the tiles wait for the mart rather than printing zeroes it never claimed", () => {
  assert.deepEqual(kevKpiTiles(null, []), []);
  const noRows = kevKpiTiles({ kev_count: 4, kev_unpatched_count: 3 }, null);
  assert.ok(!noRows.some((t) => t.label === "Ransomware-linked"));
});

test("the ranking note derives the overdue share instead of hardcoding the wolf-cry", () => {
  const note = rankingNote({ kev_count: 1651, kev_overdue_count: 1645 });
  assert.ok(note.includes("99.6%"));
  assert.ok(note.includes("ransomware"), "and it says what the order actually is");
  assert.ok(rankingNote(null).includes("ransomware"),
            "the ranking is knowable without the mart; only the share is not");
  assert.ok(!rankingNote(null).includes("%"));
});

test("a share the mart never counted is not reported as zero percent", () => {
  // `?? 0` here would print "0.0% of this catalog is already past due" — a claim about the
  // KEV backlog that nothing in the snapshot supports.
  const note = rankingNote({ kev_count: 1651, kev_overdue_count: null });
  assert.ok(!note.includes("%"), note);
  assert.ok(note.includes("almost every entry here is already past due"));
});

// -------------------------------------------------------------------------- the idle pane

test("the idle pane fills in per slice and says which one failed", () => {
  const pending = kevIdleHTML({});
  assert.match(pending, /spinner/);

  const failed = kevIdleHTML({ failed: { stats: true, worklist: true } });
  assert.doesNotMatch(failed, /spinner/);
  assert.ok(failed.includes("could not be loaded"));

  const full = kevIdleHTML({ stats: { kev_count: 2, kev_unpatched_count: 1,
                                      kev_overdue_count: 2 }, rows: [ROW] });
  assert.ok(full.includes("Known exploited"));
  assert.ok(full.includes("VERY HIGH"), "the band legend explains the words the rows wear");
  assert.ok(full.includes("ransomware"));
});

test("the idle pane prints an absent measure as an absence, never as a zero", () => {
  const html = kevIdleHTML({ stats: { kev_count: 2, kev_unpatched_count: null,
                                      kev_overdue_count: null }, rows: [] });
  assert.ok(!html.includes("undefined") && !html.includes("null"));
  assert.ok(html.includes("—"));
});

test("the idle pane does not repeat the headline the page prints above the list", () => {
  // The header KPI lives in the strip over the worklist (#154 asked for it there). The same
  // sentence again in the right pane is not twice as much information.
  const stats = { kev_count: 1651, kev_unpatched_count: 986, kev_overdue_count: 1645 };
  assert.ok(!kevIdleHTML({ stats, rows: [ROW] }).includes(kevHeadline(stats)));
});
