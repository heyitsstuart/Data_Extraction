/* Unit tests for the console shell's pure primitives (issue 152).
 *
 * These are the pieces every console tab shares — the filter-relative chip helper, the
 * two-line CVE row, and the shared CVE detail — and they are all string-in / string-out,
 * so they are testable without a browser. The DOM-bound part of the shell (workbench
 * selection wiring) is pinned by the HTTP contract tests in tests/test_serve_console.py
 * instead; per issue 138's standing decision there is no browser automation here.
 *
 * Run: node --test tests/js
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  DIMENSIONS, relativeChips, chipHTML, scoreText, epssMeterHTML,
  cveRowHTML, cveListHTML, cveDetailHTML,
} from "../../src/serve/dashboards/console/shell.js";

/* A KEV row with every signal on; spread-and-override to vary one dimension at a time. */
const ROW = {
  cve_id: "CVE-2021-44228", base_severity: "CRITICAL", base_score: 10,
  epss_score: 0.97, is_kev: true, known_ransomware_use: true, has_patch_ref: false,
  description: "Log4j JNDI lookup allows remote code execution.",
};

const texts = (chips) => chips.map((c) => c.text);

// ---------------------------------------------------------------- filter-relative chips

test("a signal that varies across the list is chipped per row, not in the header", () => {
  const { rows, header } = relativeChips(
    [{ ...ROW, is_kev: true }, { ...ROW, is_kev: false }], DIMENSIONS);
  assert.ok(texts(rows[0]).includes("KEV"));
  assert.ok(!texts(rows[1]).includes("KEV"));
  assert.ok(!texts(header).includes("KEV"));
});

test("a signal constant across the list is demoted to the header (#148 finding 4)", () => {
  // The KEV-only queue: every row wearing KEV + RANSOM + no-patch + CRITICAL is a wall of
  // red chips that distinguishes nothing. Constant dimensions belong to the list, not the
  // row, so the rows come back bare and the list header carries the four statements.
  const rows = [ROW, { ...ROW, cve_id: "CVE-2017-0144" }, { ...ROW, cve_id: "CVE-2019-0708" }];
  const chips = relativeChips(rows, DIMENSIONS);
  assert.deepEqual(chips.rows, [[], [], []]);
  assert.deepEqual(texts(chips.header), ["RANSOM", "KEV", "no patch", "CRITICAL"]);
});

test("a signal constant-off is stated nowhere — absence is not a claim worth a chip", () => {
  const rows = [
    { ...ROW, is_kev: false, known_ransomware_use: false, has_patch_ref: true },
    { ...ROW, is_kev: false, known_ransomware_use: false, has_patch_ref: true },
  ];
  const { rows: perRow, header } = relativeChips(rows, DIMENSIONS);
  assert.deepEqual(perRow, [[], []]);
  // Only severity, the one categorical dimension, has something true to say about them.
  assert.deepEqual(texts(header), ["CRITICAL"]);
});

test("severity is categorical: it demotes on one shared value, chips per row otherwise", () => {
  const mixed = relativeChips([ROW, { ...ROW, base_severity: "HIGH" }], DIMENSIONS);
  assert.deepEqual(texts(mixed.rows[0]), ["CRITICAL"]);
  assert.deepEqual(texts(mixed.rows[1]), ["HIGH"]);
  assert.ok(!texts(mixed.header).includes("CRITICAL"));

  const unscored = relativeChips(
    [{ ...ROW, base_severity: null }, { ...ROW, base_severity: null }], DIMENSIONS);
  assert.ok(texts(unscored.header).includes("Unscored"));
});

test("chips keep their slot so the row can place signals and severity in their own cells", () => {
  const bland = { ...ROW, is_kev: false, known_ransomware_use: false,
                  has_patch_ref: true, base_severity: "LOW" };
  const { rows } = relativeChips([ROW, bland], DIMENSIONS);
  assert.deepEqual(rows[0].map((c) => c.slot), ["signal", "signal", "signal", "severity"]);
  assert.deepEqual(rows[1].map((c) => c.slot), ["severity"]);
});

test("an empty list has neither row chips nor a header claim", () => {
  assert.deepEqual(relativeChips([], DIMENSIONS), { rows: [], header: [] });
});

test("a one-row list demotes everything — every dimension is trivially constant", () => {
  // Deliberate, not an edge-case oversight: with one row a chip discriminates nothing, so
  // the same rule that empties the KEV-only queue's rows applies unchanged.
  const { rows, header } = relativeChips([ROW], DIMENSIONS);
  assert.deepEqual(rows, [[]]);
  assert.deepEqual(texts(header), ["RANSOM", "KEV", "no patch", "CRITICAL"]);
});

test("chip text is escaped — mart values come from third-party feeds", () => {
  const html = chipHTML({ text: '<img src=x onerror="alert(1)">', cls: "none", slot: "signal" });
  assert.ok(!html.includes("<img"));
  assert.ok(html.includes("&lt;img"));
});

// ------------------------------------------------------------------------------- atoms

test("scores always carry one decimal so a column of them stays tabular", () => {
  // A column mixing "10" and "9.8" breaks the alignment the design leans on (#143).
  assert.equal(scoreText(10), "10.0");
  assert.equal(scoreText(9.8), "9.8");
  assert.equal(scoreText(0), "0.0");
  assert.equal(scoreText(null), "—");
  assert.equal(scoreText(undefined), "—");
});

test("the EPSS meter's fill is its probability, with a floor so it is never invisible", () => {
  assert.match(epssMeterHTML(0.97), /width:97%/);
  assert.match(epssMeterHTML(0.001), /width:2%/);
  assert.doesNotMatch(epssMeterHTML(null), /width:/);
});

// --------------------------------------------------------------------------- the row

test("the row folds the queue's information into two lines without losing any of it", () => {
  const html = cveRowHTML(ROW, { rank: 1, chips: relativeChips([ROW, {}], DIMENSIONS).rows[0] });
  assert.ok(html.includes("CVE-2021-44228"));
  assert.ok(html.includes("01"), "rank is zero-padded so the column stays tabular");
  assert.ok(html.includes("10.0"), "the CVSS base score rides beside the severity chip");
  assert.ok(html.includes("Log4j JNDI lookup"));
  assert.match(html, /class="fill"/, "the EPSS meter is on the second line");
});

test("the row carries the cve id as a data attribute so selection needs no parsing", () => {
  assert.match(cveRowHTML(ROW, { rank: 1, chips: [] }), /data-cve-id="CVE-2021-44228"/);
});

test("a CVE NVD never scored is labelled Unscored, not left blank", () => {
  // Severity is chipped by the list, not the row, so this goes through cveListHTML: an
  // unscored CVE beside a scored one must read as a stated absence, not an empty cell.
  const { list } = cveListHTML([ROW, { cve_id: "CVE-2024-0001", has_patch_ref: true }]);
  assert.ok(list.includes("CVE-2024-0001"));
  assert.ok(list.includes("Unscored"));
  assert.ok(list.includes("—"), "and its missing CVSS score reads as an em dash");
});

test("row text from the feeds is escaped, never injected", () => {
  const html = cveRowHTML(
    { cve_id: "CVE-2024-0001", description: '<script>alert(1)</script>' },
    { rank: 1, chips: [] });
  assert.ok(!html.includes("<script>"));
  assert.ok(html.includes("&lt;script&gt;"));
});

// -------------------------------------------------------------------------- the list

test("the list computes its own filter-relative chips and states the constants once", () => {
  const { header, list } = cveListHTML([ROW, { ...ROW, cve_id: "CVE-2017-0144" }]);
  assert.ok(header.includes("KEV"), "the constant signal is stated in the header");
  assert.ok(!list.includes(">KEV<"), "and so is absent from every row");
  assert.ok(list.includes("CVE-2017-0144"));
});

test("a list with nothing constant renders no header at all", () => {
  // Every dimension disagrees between the two rows, so nothing can be demoted.
  const { header } = cveListHTML([ROW, { cve_id: "CVE-2024-0001", has_patch_ref: true }]);
  assert.equal(header, "");
});

test("an empty list shows its empty state, not a blank pane", () => {
  const { list } = cveListHTML([]);
  assert.match(list, /class="empty"/);
});

// ------------------------------------------------------------------------ the detail

test("the detail reads published_date straight off the API (#147 retired the key slicing)", () => {
  const html = cveDetailHTML({ ...ROW, published_date: "2021-12-10",
                               published_date_key: 20211210 });
  assert.ok(html.includes("2021-12-10"));
  assert.ok(!html.includes("20211210"), "the YYYYMMDD key is never re-derived into a date");
});

test("the detail raises the KEV box only for a KEV CVE", () => {
  const kev = cveDetailHTML({ ...ROW, kev_vulnerability_name: "Log4Shell",
                              kev_required_action: "Apply updates." });
  assert.ok(kev.includes("Log4Shell"));
  assert.ok(kev.includes("Apply updates."));
  assert.ok(!cveDetailHTML({ ...ROW, is_kev: false }).includes("kevbox"));
});

test("the detail renders a sparse record without inventing values", () => {
  const html = cveDetailHTML({ cve_id: "CVE-2024-0001" });
  assert.ok(html.includes("CVE-2024-0001"));
  assert.ok(!html.includes("undefined"));
  assert.ok(!html.includes("null"));
});

test("the detail escapes every feed-sourced field it prints", () => {
  const html = cveDetailHTML({
    cve_id: "CVE-2024-0001", description: "<b>x</b>",
    is_kev: true, kev_vulnerability_name: "<i>y</i>",
    cwe_ids: ["<u>z</u>"], top_vendors: ["<em>w</em>"],
  });
  for (const tag of ["<b>", "<i>", "<u>", "<em>"]) assert.ok(!html.includes(tag), tag);
});

test("the detail links out with an encoded id, never a raw interpolation", () => {
  const html = cveDetailHTML({ cve_id: "CVE 2024 0001" });
  assert.ok(html.includes("CVE%202024%200001"));
});
