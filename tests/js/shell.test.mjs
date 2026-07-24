/* Unit tests for the console shell's pure primitives (issue 152).
 *
 * These are the pieces every console tab shares — the filter-relative chip helper, the
 * two-line CVE row, the shared CVE detail, and the selection/URL mapping the deep links
 * ride on — and they are all value-in / value-out, so they are testable without a browser.
 * What is left over is the DOM plumbing that joins them (listeners and innerHTML writes),
 * which has no automated cover: per issue 138's standing decision there is no browser
 * automation in this repo, so that part is verified by driving a real browser by hand.
 *
 * Run: node --test tests/js/*.test.mjs — or the whole repo's suite with pytest, which
 * drives these too (tests/test_serve_console.py).
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  DIMENSIONS, relativeChips, chipHTML, scoreText, epssMeterHTML,
  cveRowHTML, cveWideRowHTML, cveListHTML, filterRows, filterCompositionNote,
  cveDetailHTML, secondaryScoreHTML,
  kpiRowHTML, panelHTML, pendingHTML, sliceLoader,
  TREND_SERIES, trendSeries, trendOption, unscoredNote, seriesTable,
  selectionFromUrl, urlWithSelection,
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

test("a flag the API did not send is unknown, and asserts no signal either way", () => {
  // `!row.has_patch_ref` would accuse a row whose field is simply absent of having no
  // patch. Missing stays missing (the pipeline's own rule), so it chips nothing — and it
  // still counts as its own value, so a list of half-absent flags is not "constant".
  const absent = { cve_id: "CVE-2024-0001", base_severity: "HIGH" };
  const { rows, header } = relativeChips([absent, absent], DIMENSIONS);
  assert.deepEqual(rows, [[], []]);
  assert.deepEqual(texts(header), ["HIGH"], "only severity has anything to say");

  const mixed = relativeChips([absent, { ...absent, has_patch_ref: false }], DIMENSIONS);
  assert.deepEqual(texts(mixed.rows[0]), [], "unknown patch state chips nothing");
  assert.deepEqual(texts(mixed.rows[1]), ["no patch"], "a known absence still chips");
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
  // The floor makes a small signal visible; it must not invent one where there is none.
  assert.match(epssMeterHTML(0), /width:0%/);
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

test("a tab may replace the evidence line, but never the line that identifies the CVE", () => {
  // The seam #154 uses: the KEV worklist shows the EPSS band its ranking is built on where
  // the Console feed shows the raw meter. What must not vary with it is line one — rank,
  // id, signals, severity + CVSS — because that is the part three tabs are read against.
  const html = cveRowHTML(ROW, { rank: 1, chips: [], evidence: "<i>band</i>" });
  assert.ok(html.includes("<i>band</i>"));
  assert.doesNotMatch(html, /class="meter"/, "the default evidence is replaced, not joined");
  for (const fragment of ["01", "CVE-2021-44228", "10.0", "Log4j JNDI lookup"]) {
    assert.ok(html.includes(fragment), fragment);
  }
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

test("the header is the strip's contents, not a second strip around them", () => {
  // The split-pane skeleton already ships <div class="lhead">; returning another wrapper
  // would nest one inside the other and double its border and padding.
  const { header } = cveListHTML([ROW, { ...ROW, cve_id: "CVE-2017-0144" }]);
  assert.ok(header.includes("lhead-label"));
  assert.ok(!header.includes('class="lhead"'));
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

test("the wide row says the same things as the folded one, on one line", () => {
  // #143 accepted both forms; a list that owns the whole pane uses this one. What must NOT
  // differ is the content — same id, same verdict, same evidence, same selection hook.
  const chips = relativeChips([ROW, {}], DIMENSIONS).rows[0];
  const wide = cveWideRowHTML(ROW, { rank: 1, chips });
  for (const fragment of ["CVE-2021-44228", "10.0", "Log4j JNDI lookup", "data-cve-id="]) {
    assert.ok(wide.includes(fragment), fragment);
  }
  assert.match(wide, /class="fill"/, "the EPSS meter rides along too");
  assert.match(wide, /class="wrow"/, "but it is its own row form, not the folded one");
});

test("the list renders either row form from one chip computation", () => {
  // The rule-bearing half (what is constant, what is chipped) must not exist twice: the
  // wide list and the folded list of the same rows differ in markup, never in what they say.
  const rows = [ROW, { ...ROW, cve_id: "CVE-2017-0144", base_severity: "HIGH" }];
  const folded = cveListHTML(rows);
  const wide = cveListHTML(rows, { row: cveWideRowHTML });
  assert.equal(wide.header, folded.header);
  assert.match(wide.list, /class="wrow"/);
  assert.doesNotMatch(wide.list, /class="crow"/);
  for (const text of ["CRITICAL", "HIGH"]) assert.ok(wide.list.includes(text), text);
});

// ------------------------------------------------------------------------ the filters

test("severity chips OR each other and AND the KEV chip", () => {
  const rows = [
    { cve_id: "A", base_severity: "CRITICAL", is_kev: true },
    { cve_id: "B", base_severity: "HIGH", is_kev: false },
    { cve_id: "C", base_severity: "CRITICAL", is_kev: false },
  ];
  const ids = (f) => filterRows(rows, f).map((r) => r.cve_id);
  assert.deepEqual(ids({}), ["A", "B", "C"], "no chip pressed shows everything");
  assert.deepEqual(ids({ severities: ["CRITICAL", "HIGH"] }), ["A", "B", "C"]);
  assert.deepEqual(ids({ kev: true }), ["A"]);
  assert.deepEqual(ids({ kev: true, severities: ["HIGH"] }), [], "the two narrow together");
});

test("a severity filter never claims an unscored CVE", () => {
  // "Unscored" is the absence of a severity, not a quiet fifth one: it must not answer to
  // a CRITICAL filter, and a KEV filter must not sweep in a row whose flag is missing.
  const rows = [{ cve_id: "A", base_severity: null, is_kev: true },
                { cve_id: "B" }];
  assert.deepEqual(filterRows(rows, { severities: ["CRITICAL"] }), []);
  assert.deepEqual(filterRows(rows, { kev: true }).map((r) => r.cve_id), ["A"]);
});

test("a severity chip finds CNA-rated CVEs, not just NVD-rated ones (issue 158)", () => {
  // Pressing CRITICAL asks about the CVE, not about NVD's queue. On the real catalog the
  // NVD-only reading hid 85 critical CVEs that are in CISA KEV.
  const rows = [
    { cve_id: "A", base_severity: "CRITICAL", effective_base_severity: "CRITICAL",
      score_provenance: "NVD" },
    { cve_id: "B", base_severity: null, effective_base_severity: "CRITICAL",
      score_provenance: "SECONDARY_ONLY" },
    { cve_id: "C", base_severity: null, effective_base_severity: null,
      score_provenance: "NONE" },
  ];
  assert.deepEqual(filterRows(rows, { severities: ["CRITICAL"] }).map((r) => r.cve_id),
                   ["A", "B"]);
  // A CVE nobody scored is still not a severity, so it still matches nothing.
  assert.deepEqual(filterRows(rows, { severities: ["CRITICAL", "HIGH", "MEDIUM", "LOW"] })
                     .map((r) => r.cve_id), ["A", "B"]);
});

test("rows from a snapshot without the effective column filter exactly as before", () => {
  // A published bundle predating issue 158 has base_severity and nothing else; the chips
  // must keep working against it rather than silently matching nothing.
  const rows = [{ cve_id: "A", base_severity: "HIGH" }, { cve_id: "B", base_severity: "LOW" }];
  assert.deepEqual(filterRows(rows, { severities: ["HIGH"] }).map((r) => r.cve_id), ["A"]);
});

test("a filtered list states its composition when NVD did not rate all of it", () => {
  // The list can hold more CRITICALs than the KPI tile counts — the tile measures NVD's
  // ratings, the filter finds CVEs. Intended, but an unexplained mismatch reads as a bug.
  const rows = [
    { score_provenance: "NVD" }, { score_provenance: "NVD" },
    { score_provenance: "SECONDARY_ONLY" },
  ];
  const note = filterCompositionNote(rows, { severities: ["CRITICAL"] });
  assert.match(note, /3 shown/);
  assert.match(note, /2 rated by NVD/);
  assert.match(note, /1 by a CNA or vendor/);
});

test("the composition note stays quiet when it would add nothing", () => {
  const allNvd = [{ score_provenance: "NVD" }, { score_provenance: "NVD" }];
  assert.equal(filterCompositionNote(allNvd, { severities: ["CRITICAL"] }), "",
               "no CNA-only rows, nothing to reconcile");
  assert.equal(filterCompositionNote([{ score_provenance: "SECONDARY_ONLY" }], {}), "",
               "no severity chip pressed, so no mismatch to explain");
  assert.equal(filterCompositionNote([], { severities: ["CRITICAL"] }), "");
  assert.equal(filterCompositionNote(null, { severities: ["CRITICAL"] }), "");
});

test("the ransomware and no-patch filters accuse no row the snapshot is silent about", () => {
  // The worklist's own chips (#154). `!row.has_patch_ref` would sweep in every row whose
  // flag is simply absent — the same unknown-is-not-false rule the row chips keep, applied
  // to the filter that hides everything else.
  const rows = [
    { cve_id: "A", known_ransomware_use: true, has_patch_ref: false },
    { cve_id: "B", known_ransomware_use: false, has_patch_ref: true },
    { cve_id: "C" },
  ];
  const ids = (f) => filterRows(rows, f).map((r) => r.cve_id);
  assert.deepEqual(ids({ ransomware: true }), ["A"]);
  assert.deepEqual(ids({ noPatch: true }), ["A"]);
  assert.deepEqual(ids({ ransomware: true, noPatch: true }), ["A"], "chips narrow together");
  assert.deepEqual(ids({}), ["A", "B", "C"]);
});

// --------------------------------------------------------------------------- the KPIs

test("the KPI row is markup only — the tiles' values arrive already formatted", () => {
  // Shared so two tabs headline different measures without rendering them as two
  // different-looking objects; the em dash a tile carries is the mart's NULL, preserved
  // by whoever formatted it rather than coerced to a zero here.
  const html = kpiRowHTML([{ label: "No patch reference", value: "986", hint: "movable" },
                           { label: "Overdue", value: "—" }]);
  assert.ok(html.includes("986") && html.includes("—") && html.includes("movable"));
  assert.equal(kpiRowHTML([]), "", "no tiles draws no empty grid");
});

test("KPI labels and hints are escaped like every other string the shell prints", () => {
  assert.ok(!kpiRowHTML([{ label: "<b>x</b>", value: "<i>1</i>", hint: "<u>y</u>" }])
    .match(/<[biu]>/));
});

// ---------------------------------------------------------------------- the idle pane

test("a panel drops its sub-heading rather than drawing an empty one", () => {
  assert.ok(panelHTML("KEV worklist", "", "<p>x</p>").includes("<p>x</p>"));
  assert.doesNotMatch(panelHTML("KEV worklist", "", "<p>x</p>"), /class="sub"/);
  assert.match(panelHTML("KEV worklist", "most dangerous first", ""), /class="sub"/);
  assert.ok(!panelHTML("<b>t</b>", "<i>s</i>", "").match(/<[bi]>/), "and both are escaped");
});

test("a panel with no data distinguishes still-loading from could-not-load", () => {
  // Two different things to say. An empty box would claim the third — that there is no
  // data — which is a statement about the snapshot, not about the request.
  assert.match(pendingHTML("the KEV KPIs"), /spinner/);
  assert.match(pendingHTML("the KEV KPIs", true), /class="empty"/);
  assert.ok(pendingHTML("the KEV KPIs", true).includes("see the banner above"),
            "and it points at where the reason is");
});

test("a failing slice records itself, banners, and still lets its siblings finish", async () => {
  // The tabs load their panes through Promise.all over several slices; one rejecting would
  // abandon the rest, so the loader must swallow the failure after recording it.
  //
  // The banner it raises is common.js's, which writes to the page's one .banner element —
  // the only DOM this file needs, stubbed here so the loader's own contract (what it
  // records, what it re-runs) is testable without a browser.
  const banner = { textContent: "", classList: { add() {} } };
  globalThis.document = { querySelector: () => banner };

  const failed = {};
  const seen = [];
  const load = sliceLoader({
    api: async (path) => { if (path === "/bad") throw new Error("boom"); return { path }; },
    failed,
    after: (key) => seen.push(key),
  });
  try {
    await Promise.all([
      load("good", "the good one", "/good", (data) => seen.push(data.path)),
      load("bad", "the bad one", "/bad", () => assert.fail("apply must not run")),
    ]);
    assert.deepEqual(failed, { bad: true }, "only the failure is recorded");
    assert.deepEqual([...seen].sort(), ["/good", "bad", "good"].sort(),
                     "and every slice reports back, failed or not");
    assert.ok(banner.textContent.includes("boom"), "with the reason on the banner");
  } finally {
    delete globalThis.document;
  }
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

test("the detail's raw-JSON link follows the api base, not the page's own origin", () => {
  // The console can be dropped onto a static host separate from the API (common.js's
  // <meta name="api-base">); the link has to point at the API either way.
  const html = cveDetailHTML({ cve_id: "CVE-2024-0001" }, { apiBase: "https://api.example" });
  assert.ok(html.includes("https://api.example/cves/CVE-2024-0001"));
});

// ------------------------------------------------- the secondary score (issue 158)

const SECONDARY_ONLY = {
  cve_id: "CVE-2024-0002", score_provenance: "SECONDARY_ONLY",
  base_score: null, base_severity: null,
  secondary_base_score: 8.8, secondary_base_severity: "HIGH",
  secondary_cvss_version: "3.1", secondary_source_identifier: "audit@patchstack.com",
  secondary_scorer_count: 1,
};

test("a CVE NVD has not scored shows who did score it, not an em dash", () => {
  // The bug issue 158 exists for: an empty CVSS cell reads as "harmless" when the real
  // answer is that a CNA rated it HIGH and NVD has not looked yet.
  const html = secondaryScoreHTML(SECONDARY_ONLY);
  assert.match(html, /NVD has not scored this CVE/);
  assert.match(html, /HIGH/);
  assert.match(html, /8\.8/);
  assert.match(html, /audit@patchstack\.com/);
  assert.match(html, /CVSS 3\.1/);
});

test("the detail's title chip blames the gap on NVD, not on the CVE", () => {
  const html = cveDetailHTML(SECONDARY_ONLY);
  assert.ok(html.includes("No NVD score"));
  // ...while a CVE nobody scored keeps the plain word.
  assert.ok(cveDetailHTML({ cve_id: "CVE-3", score_provenance: "NONE" })
    .includes("Unscored"));
});

test("a CVE nobody scored says so outright", () => {
  const html = secondaryScoreHTML({ cve_id: "CVE-3", score_provenance: "NONE" });
  assert.match(html, /none from any CNA or vendor/);
  assert.match(html, /unscored means unscored/);
});

test("a concurring secondary score is not printed, a disagreeing one is", () => {
  // Every CVE with an NVD score also tends to carry a secondary one; printing all of them
  // would bury the only case a reader needs — the two sources disagreeing.
  const agree = secondaryScoreHTML({
    score_provenance: "NVD", base_severity: "HIGH",
    secondary_base_score: 7.9, secondary_base_severity: "HIGH",
  });
  assert.equal(agree, "");
  const differ = secondaryScoreHTML({
    score_provenance: "NVD", base_severity: "MEDIUM", base_score: 5.4,
    secondary_base_score: 9.1, secondary_base_severity: "CRITICAL",
    secondary_source_identifier: "cna@vuldb.com", secondary_scorer_count: 1,
  });
  assert.match(differ, /cna@vuldb\.com/);
  assert.match(differ, /CRITICAL/);
  assert.match(differ, /against NVD's MEDIUM/);
});

test("the count of other scorers is stated rather than silently collapsed", () => {
  const html = secondaryScoreHTML({ ...SECONDARY_ONLY, secondary_scorer_count: 3 });
  assert.match(html, /\+2 other sources/);
  assert.match(
    secondaryScoreHTML({ ...SECONDARY_ONLY, secondary_scorer_count: 2 }),
    /\+1 other source\b/);
});

test("the secondary line invents nothing when there is no secondary score", () => {
  assert.equal(secondaryScoreHTML(null), "");
  assert.equal(secondaryScoreHTML({ score_provenance: "NVD", base_severity: "HIGH" }), "");
  // A snapshot predating the columns has no provenance at all — say nothing, not "undefined".
  assert.equal(secondaryScoreHTML({ cve_id: "CVE-4" }), "");
});

test("the secondary line escapes the scorer id, which is feed-sourced", () => {
  const html = secondaryScoreHTML({ ...SECONDARY_ONLY,
                                    secondary_source_identifier: "<b>evil</b>" });
  assert.ok(!html.includes("<b>"));
});

// ------------------------------------------------------------------- the deep link

test("a URL's selection is the CVE it names, and nothing when it names none", () => {
  assert.equal(selectionFromUrl("?cve=CVE-2021-44228"), "CVE-2021-44228");
  assert.equal(selectionFromUrl("?cve=CVE-2021-44228&q=log4j"), "CVE-2021-44228");
  assert.equal(selectionFromUrl("?q=log4j"), null);
  assert.equal(selectionFromUrl(""), null);
  assert.equal(selectionFromUrl("?cve="), null, "an empty selection is no selection");
});

test("selecting writes the CVE to the URL and clearing removes it, keeping the rest", () => {
  const base = "https://console.example/console/?q=log4j";
  const selected = urlWithSelection(base, "CVE-2021-44228");
  assert.ok(selected.includes("q=log4j"), "the tab's own state survives a selection");
  assert.equal(selectionFromUrl(new URL(selected).search), "CVE-2021-44228");
  assert.equal(selectionFromUrl(new URL(urlWithSelection(selected, null)).search), null);
});

test("a selection survives the round trip through a shared link", () => {
  // Select, copy the address, paste it somewhere else: the same CVE must open. Ids with
  // characters the query string would otherwise eat are what makes this non-trivial.
  for (const cveId of ["CVE-2021-44228", "CVE-2024-0001", "CVE 2024 0001", "a&b=c"]) {
    const href = urlWithSelection("https://console.example/console/", cveId);
    assert.equal(selectionFromUrl(new URL(href).search), cveId, cveId);
  }
});

/* ------------------------------------------------- the severity trend (moved here in #157)
 *
 * The trend was the Console overview's until Analytics needed the same chart at document
 * width; the two tabs differ only in how many months they show, so the fold, the chart's
 * shape and the backlog callout live in the shell and its window is a parameter.
 */

const STATS = {
  total_cves: 349051, unscored_count: 120000,
  secondary_only_count: 117900, no_score_anywhere_count: 2100,
};

test("the unscored callout names the backlog the grey line is", () => {
  const note = unscoredNote(STATS);
  assert.match(note, /34\.4%/);            // 120000 / 349051
  assert.match(note, /120,000/);
  assert.match(note, /not a low-severity one/);
  assert.equal(unscoredNote(null), "");
  assert.equal(unscoredNote({ total_cves: 0 }), "", "no catalog, no claim about it");
});

test("the callout splits the backlog instead of hedging about it (issue 158)", () => {
  // It used to end on "a CVE MAY still carry a vendor's own score the pipeline does not
  // ingest" — true when nothing measured the overlap, and false the moment one did.
  const note = unscoredNote(STATS);
  assert.match(note, /117,900/);
  assert.match(note, /2,100/);
  assert.ok(!/does not ingest/i.test(note));
  assert.ok(!/\bmay\b/i.test(note), "the split is measured, so it is stated");
});

test("a snapshot without the split columns keeps the share and drops the claim", () => {
  // Older published snapshots have unscored_count but neither half. The note must not
  // print "undefined", and must not imply the missing halves are zero.
  const note = unscoredNote({ total_cves: 349051, unscored_count: 120000 });
  assert.match(note, /34\.4%/);
  assert.match(note, /not a low-severity one\.$/);
  assert.ok(!/undefined|NaN|\b0\b/.test(note));
});

// --------------------------------------------------------------------------- the trend

const TREND_ROWS = [
  { year: 2025, month: 11, base_severity: "CRITICAL", cve_count: 5 },
  { year: 2025, month: 11, base_severity: null, cve_count: 40 },
  { year: 2025, month: 12, base_severity: "CRITICAL", cve_count: 7 },
  { year: 2025, month: 12, base_severity: "HIGH", cve_count: 9 },
];

test("the trend is one line per severity plus the labelled absence", () => {
  const { series } = trendSeries(TREND_ROWS);
  assert.deepEqual(series.map((s) => s.key),
                   ["CRITICAL", "HIGH", "MEDIUM", "LOW", "Unscored"]);
  // NVD's own silence is named, not left as a blank or folded into "Low" (#148 finding 3).
  assert.equal(series.at(-1).name, "Unscored by NVD");
  assert.deepEqual(TREND_SERIES.at(-1).key, "Unscored");
});

test("a month a severity never appeared in is a zero, not a gap", () => {
  // The mart groups observed CVEs, so a missing (month, severity) pair means none were
  // published. A line that skipped the month would read as missing data instead.
  const { labels, series } = trendSeries(TREND_ROWS);
  assert.deepEqual(labels, ["2025-11", "2025-12"]);
  const high = series.find((s) => s.key === "HIGH");
  assert.deepEqual(high.data, [0, 9]);
  assert.deepEqual(series.find((s) => s.key === "Unscored").data, [40, 0]);
  // Every line has one point per label, whatever the mart carried.
  for (const s of series) assert.equal(s.data.length, labels.length, s.key);
});

test("the trend shows a trailing window, oldest months dropped not sampled", () => {
  const rows = Array.from({ length: 8 }, (_, i) => (
    { year: 2025, month: i + 1, base_severity: "HIGH", cve_count: i }));
  const { labels } = trendSeries(rows, { months: 3 });
  assert.deepEqual(labels, ["2025-06", "2025-07", "2025-08"]);
});

test("months sort chronologically, not as the strings 2025-9 and 2025-10", () => {
  const rows = [
    { year: 2025, month: 9, base_severity: "HIGH", cve_count: 1 },
    { year: 2025, month: 10, base_severity: "HIGH", cve_count: 2 },
    { year: 2026, month: 1, base_severity: "HIGH", cve_count: 3 },
  ];
  assert.deepEqual(trendSeries(rows).labels, ["2025-09", "2025-10", "2026-01"]);
});

test("the trend chart is multi-line and never stacked (#148 finding 3)", () => {
  const option = trendOption(trendSeries(TREND_ROWS), {
    base: { grid: { left: 8 }, legend: { top: 0 }, xAxis: {}, yAxis: {} },
    colors: { CRITICAL: "#b7d3f6", HIGH: "#6da7ec", MEDIUM: "#2a78d6", LOW: "#184f95",
              Unscored: "#898781" },
    ink: { secondary: "#c3c2b7", muted: "#898781" },
  });
  assert.equal(option.series.length, 5);
  for (const s of option.series) {
    assert.equal(s.type, "line");
    assert.equal(s.stack, undefined, `${s.name} must not stack`);
    assert.equal(s.lineStyle.width, 2);
  }
});

test("the chart takes its colours in, and never invents one", () => {
  const colors = { CRITICAL: "#b7d3f6", HIGH: "#6da7ec", MEDIUM: "#2a78d6",
                   LOW: "#184f95", Unscored: "#898781" };
  const option = trendOption(trendSeries(TREND_ROWS), { colors, ink: {} });
  // In the series' own order, so a hue follows the severity and never its rank in a filter.
  assert.deepEqual(option.color, Object.values(colors));
});

test("identity is carried beyond colour: a legend and an end label per line", () => {
  // The severity ramp is ordinal, so adjacent steps are close by construction — the
  // dataviz validator's normal-vision floor fails on MEDIUM/LOW against this surface.
  // Secondary encoding is therefore mandatory, not decorative.
  const option = trendOption(trendSeries(TREND_ROWS),
                             { base: { legend: {} }, colors: {}, ink: {} });
  assert.deepEqual(option.legend.data,
                   ["Critical", "High", "Medium", "Low", "Unscored by NVD"]);
  for (const s of option.series) assert.equal(s.endLabel.show, true);
});

test("seriesTable projects a fold to one row per label, a column per series", () => {
  // The always-available non-colour reading, shared by the Console trend, the Analytics
  // trend and the Analytics patch bars — one row per label (month/year), the label column
  // named by keyName, then a value per series.
  const fold = {
    labels: ["2024", "2025"],
    series: [{ key: "with", name: "With patch reference", data: [13, 0] },
             { key: "without", name: "No patch reference", data: [5, 7] }],
  };
  const { columns, rows } = seriesTable("year", fold);
  assert.deepEqual(columns, ["year", "With patch reference", "No patch reference"]);
  assert.deepEqual(rows, [
    { year: "2024", "With patch reference": 13, "No patch reference": 5 },
    { year: "2025", "With patch reference": 0, "No patch reference": 7 },
  ]);
});

test("seriesTable of an empty fold is the header alone, no rows", () => {
  // A chart whose data has not landed still has a table to render into; it must be empty,
  // not a row of undefineds.
  assert.deepEqual(seriesTable("month", { labels: [], series: [] }),
                   { columns: ["month"], rows: [] });
  assert.deepEqual(seriesTable("month"), { columns: ["month"], rows: [] });
});
