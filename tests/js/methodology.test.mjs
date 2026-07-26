/* Unit tests for the Methodology tab's own rules (issue 156).
 *
 * The tab is archetype B (a full-width document, #148) and it is the one page whose subject
 * is the data rather than the CVEs: where every number came from, how fresh it is, and what
 * it cannot tell you. What is specific to it — and therefore tested here — is that it states
 * all of that from what the API actually served, never from figures written into the page:
 *
 *   the marks      a freshness mark is the newest record from a source, not a fetch time
 *   the counting   which mart rows may be summed and which may not
 *   the rule       the anomaly thresholds are the endpoint's, printed off its response
 *   the degrading  a limitation still states its rule when its figure could not be loaded
 *
 * Everything value-in / value-out, like the shell's primitives; the DOM plumbing that joins
 * them is verified by hand in a real browser (issue 138's no-browser-automation decision).
 *
 * Run: node --test tests/js/*.test.mjs — or pytest, which drives these too.
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  SOURCES, LIMITATIONS, snapshotAgeText, sourceRows, provenanceTiles, bundleRows,
  apiOnlyDatasets, snapshotMismatchNote, unanalyzedCves,
  scoringRows, limitationsHTML, documentHTML,
} from "../../src/serve/dashboards/console/methodology.js";

/* The manifest/health endpoint's payload, as src/serve/app.py serves it. */
const HEALTH = {
  status: "ok",
  snapshot_id: "20260722T041100Z-17efcf3d",
  build_timestamp: "2026-07-22T04:11:00Z",
  high_water_marks: {
    max_published_date: "2026-07-21",
    epss_score_date: "2026-07-21",
    kev_catalog_date: "2026-06-18",
  },
  datasets: [
    { name: "cve_catalog_mart", format: "parquet", row_count: 350507 },
    { name: "weakness_mart", format: "parquet", row_count: 1200 },
    { name: "weakness_mart", format: "csv", row_count: 1200 },
    { name: "headline_stats_mart", format: "parquet", row_count: 1 },
  ],
};

/* The downloads index, as src/serve/bundle.py serves it: every mart the manifest carries,
 * the per-CVE catalog included since issue 175 retired the Layer-3 carve-out. */
const INDEX = {
  snapshot_id: HEALTH.snapshot_id,
  build_timestamp: HEALTH.build_timestamp,
  freshness: HEALTH.high_water_marks,
  datasets: [
    { name: "cve_catalog_mart", format: "parquet", row_count: 350507,
      url: "/bundle/20260722T041100Z-17efcf3d/marts/cve_catalog_mart.parquet" },
    { name: "weakness_mart", format: "parquet", row_count: 1200,
      url: "/bundle/20260722T041100Z-17efcf3d/marts/weakness_mart.parquet" },
    { name: "weakness_mart", format: "csv", row_count: 1200,
      url: "/bundle/20260722T041100Z-17efcf3d/marts/weakness_mart.csv" },
    { name: "headline_stats_mart", format: "parquet", row_count: 1,
      url: "/bundle/20260722T041100Z-17efcf3d/marts/headline_stats_mart.parquet" },
  ],
};

const STATS = {
  total_cves: 350507, critical_count: 30000, unscored_count: 82000,
  // The unscored bucket's two halves (issue 158); they reconcile with unscored_count.
  secondary_only_count: 79900, no_score_anywhere_count: 2100,
  kev_count: 1651, kev_overdue_count: 1645, kev_unpatched_count: 986,
  patch_reference_share: 0.4123, scored_coverage_share: 0.766,
};

/* cvss_methodology_mart: one row per (version x scorer). `cve_count` is a DISTINCT count
 * WITHIN its version, so the same CVE appears in every version it was scored under. */
const METHODOLOGY = [
  { cvss_version: "2.0", source_type: "Secondary", score_count: 39000, cve_count: 39000 },
  { cvss_version: "3.1", source_type: "Primary", score_count: 268000, cve_count: 268000 },
  { cvss_version: "3.1", source_type: "Secondary", score_count: 41000, cve_count: 41000 },
];

/* exploitability_mart: one row per (vector x analysed x exploit-ref x patch-ref). The
 * groups are disjoint, so these counts DO sum. */
const EXPLOITABILITY = [
  { attack_vector: "NETWORK", is_analyzed: true, has_patch_ref: true, cve_count: 100 },
  { attack_vector: "NETWORK", is_analyzed: false, has_patch_ref: false, cve_count: 40 },
  { attack_vector: null, is_analyzed: false, has_patch_ref: false, cve_count: 60 },
];

const ACTIVITY = {
  anomaly_days: [
    { day: "2026-06-16", modified_count: 213000 },
    { day: "2026-06-17", modified_count: 124000 },
  ],
  anomaly_rule: { median_factor: 10, catalog_share: 0.05 },
  new: [], active: [],
};

const ALL = {
  health: HEALTH, index: INDEX, stats: STATS, methodology: METHODOLOGY,
  exploitability: EXPLOITABILITY, activity: ACTIVITY, failed: {},
  now: new Date("2026-07-23T10:11:00Z"),
};

const limitation = (id) => LIMITATIONS.find((l) => l.id === id);
const textOf = (id, data) => limitation(id).text(data).join(" ");

// --------------------------------------------------------------------------- the age

test("the snapshot's age is stated at the coarseness it is known to", () => {
  const built = "2026-07-22T04:11:00Z";
  assert.equal(snapshotAgeText(built, new Date("2026-07-22T04:40:00Z")), "under an hour ago");
  assert.equal(snapshotAgeText(built, new Date("2026-07-22T05:30:00Z")), "1 hour ago");
  assert.equal(snapshotAgeText(built, new Date("2026-07-23T04:11:00Z")), "24 hours ago");
  assert.equal(snapshotAgeText(built, new Date("2026-07-25T04:11:00Z")), "3 days ago");
});

test("a reader's clock running behind the build does not age the snapshot backwards", () => {
  // The one comparison on this page that uses the reader's own clock. A browser a few
  // minutes slow must read as "just built", never as "-1 days ago", which would look like
  // a broken page rather than a slightly wrong clock.
  assert.equal(snapshotAgeText("2026-07-22T04:11:00Z", new Date("2026-07-22T04:00:00Z")),
               "under an hour ago");
});

test("an unknown build timestamp is an em dash, never a computed age", () => {
  assert.equal(snapshotAgeText(null, new Date()), "—");
  assert.equal(snapshotAgeText(undefined, new Date()), "—");
  assert.equal(snapshotAgeText("not a timestamp", new Date()), "—");
});

// ------------------------------------------------------------------------ the sources

test("every freshness mark the manifest publishes is claimed by a source", () => {
  // The drift check on this side of the seam: a mark added to the manifest that no source
  // row reads would simply never be displayed, and this page would be quietly incomplete.
  // (tests/test_serve_console.py pins the same set against a real published snapshot.)
  const claimed = new Set(SOURCES.map((s) => s.mark).filter(Boolean));
  for (const key of Object.keys(HEALTH.high_water_marks)) {
    assert.ok(claimed.has(key), `no source reads the ${key} freshness mark`);
  }
});

test("a source's mark is dated relative to the build, not to the reader", () => {
  const rows = sourceRows(HEALTH.high_water_marks, HEALTH.build_timestamp);
  const kev = rows.find((r) => r.mark === "kev_catalog_date");
  assert.equal(kev.date, "2026-06-18");
  assert.equal(kev.age, "34 days before the build");
  const nvd = rows.find((r) => r.mark === "max_published_date");
  assert.equal(nvd.age, "1 day before the build");
});

test("a mark dated on the build day says so rather than reading as zero days", () => {
  const rows = sourceRows({ max_published_date: "2026-07-22" }, HEALTH.build_timestamp);
  assert.equal(rows.find((r) => r.mark === "max_published_date").age,
               "the day the snapshot was built");
});

test("a source with no published mark and a mark with no value are different states", () => {
  const rows = sourceRows({ max_published_date: null }, HEALTH.build_timestamp);
  // A source the manifest publishes no mark for at all: its age is not unknown-in-this-
  // snapshot, it is unmeasured by construction, and saying so is the honest reading.
  const unmarked = rows.find((r) => r.mark === null);
  assert.ok(unmarked, "no source is carried without a freshness mark");
  assert.match(unmarked.age, /no freshness mark/);
  assert.equal(unmarked.date, null);
  // A mark that exists but is NULL in this snapshot (nothing from that feed loaded yet).
  const nvd = rows.find((r) => r.mark === "max_published_date");
  assert.equal(nvd.date, null);
  assert.match(nvd.age, /not recorded/);
});

test("the sources table survives a manifest that could not be read", () => {
  const rows = sourceRows(null, null);
  assert.equal(rows.length, SOURCES.length);
  for (const row of rows) assert.equal(row.date, null);
});

// ------------------------------------------------------------------------- the bundle

test("the bundle table is one row per mart, folding its formats together", () => {
  const rows = bundleRows(INDEX);
  assert.deepEqual(rows.map((r) => r.name),
                   ["cve_catalog_mart", "headline_stats_mart", "weakness_mart"]);
  const weakness = rows[2];
  assert.equal(weakness.row_count, 1200);
  assert.deepEqual(weakness.files.map((f) => f.format), ["parquet", "csv"]);
  assert.ok(weakness.files.every((f) => f.url.includes("weakness_mart")));
});

test("the bundle table is empty rather than broken when the index is missing", () => {
  assert.deepEqual(bundleRows(null), []);
  assert.deepEqual(bundleRows({}), []);
});

test("a mart in the manifest but not in the bundle is named as API-only", () => {
  // Nothing is carved out today (issue 175), but the derivation is what keeps this page from
  // being a second copy of src/serve/bundle.py: a mart withheld from the bundle tomorrow is
  // named here without this file being edited, and one restored disappears from the callout.
  const withheld = { ...INDEX,
                     datasets: INDEX.datasets.filter((d) => d.name !== "weakness_mart") };
  assert.deepEqual(apiOnlyDatasets(HEALTH, withheld), ["weakness_mart"]);
  assert.deepEqual(apiOnlyDatasets(null, INDEX), []);
  assert.deepEqual(apiOnlyDatasets(HEALTH, null), []);
});

test("with nothing carved out, the panel offers the catalog and claims no exception", () => {
  // Issue 175 retired the Layer-3 carve-out, so the snapshot now publishes and serves one
  // set of marts. The panel's standing claim — "every mart behind this console, downloadable
  // whole" — is only true if the catalog is a row in the table rather than a footnote saying
  // it is not downloadable, and this asserts the page reads the difference that way.
  assert.deepEqual(apiOnlyDatasets(HEALTH, INDEX), []);
  const html = documentHTML(ALL);
  assert.ok(!html.includes("Not downloadable"),
            "nothing is API-only, so the exception callout must not render");
  assert.match(html, /href="[^"]*cve_catalog_mart\.parquet"/,
               "the catalog is offered as a download, not merely named");

  // The callout is now a branch production never takes, which is exactly why it needs cover:
  // it must state the difference it was handed, not the catalog it used to be written about.
  const withheld = documentHTML({
    ...ALL,
    index: { ...INDEX,
             datasets: INDEX.datasets.filter((d) => d.name !== "cve_catalog_mart") },
  });
  assert.match(withheld, /Not downloadable: <span class="mono">cve_catalog_mart<\/span>/);
  assert.ok(!withheld.includes("too large to ship to a browser"),
            "the retired rationale must not survive as prose");
});

test("two calls landing on different snapshots is reported, not averaged over", () => {
  assert.equal(snapshotMismatchNote(INDEX, HEALTH), "");
  const note = snapshotMismatchNote(INDEX, { ...HEALTH, snapshot_id: "20260723T0000Z-ff" });
  assert.match(note, /20260722T041100Z-17efcf3d/);
  assert.match(note, /20260723T0000Z-ff/);
  // Nothing to compare is not a mismatch.
  assert.equal(snapshotMismatchNote(null, HEALTH), "");
  assert.equal(snapshotMismatchNote(INDEX, null), "");
});

// ------------------------------------------------------------------------- the tiles

test("a provenance tile with nothing behind it is an em dash, never a zero", () => {
  const tiles = provenanceTiles({}, new Date());
  assert.deepEqual(tiles.map((t) => t.value), ["—", "—", "—"]);
  const real = provenanceTiles(ALL, ALL.now);
  assert.equal(real[1].value, "350,507");
  // Three downloadable marts, the catalog among them since issue 175 retired the carve-out.
  assert.equal(real[2].value, "3");
});

// -------------------------------------------------------------------- what may be summed

test("the scoring table reads in the order the headline is chosen", () => {
  // Newest version first and Primary above Secondary within it — the same preference
  // src/transform/cvss_extractor.py applies, so the table reads top-down as "what a CVE is
  // scored by if it has it" rather than in the mart's ascending contract order.
  const rows = scoringRows([
    ...METHODOLOGY,
    { cvss_version: "4.0", source_type: "Secondary", score_count: 12, cve_count: 12 },
  ]);
  assert.deepEqual(rows.map((r) => `${r.cvss_version} ${r.source_type}`),
                   ["4.0 Secondary", "3.1 Primary", "3.1 Secondary", "2.0 Secondary"]);
  assert.equal(rows[1].scorer, "NVD (Primary)");
  assert.equal(rows[0].scorer, "CNA or vendor (Secondary)");
  // A scorer type nobody has a phrase for keeps its own name rather than vanishing.
  assert.equal(scoringRows([{ cvss_version: "3.1", source_type: "Unknown" }])[0].scorer,
               "Unknown");
  assert.deepEqual(scoringRows(null), []);
});

test("un-analysed CVEs are summed, because those mart groups are disjoint", () => {
  assert.deepEqual(unanalyzedCves(EXPLOITABILITY), { unanalyzed: 100, total: 200 });
  assert.equal(unanalyzedCves([]), null);
  assert.equal(unanalyzedCves(null), null);
});

test("a group with no count withholds the share rather than shrinking the total", () => {
  // A `?? 0` here would understate BOTH figures by an unknown amount and say so nowhere —
  // the same lie as a missing measure rendered as a zero. The whole reading is withheld,
  // and the sentence that would have carried it is simply not written.
  assert.equal(unanalyzedCves([...EXPLOITABILITY,
                               { is_analyzed: true, cve_count: null }]), null);
  const text = textOf("patch", {
    ...ALL, exploitability: [...EXPLOITABILITY, { is_analyzed: false }],
  });
  assert.ok(!text.includes("has not been analysed by NVD"));
  // And the rest of the limitation is untouched — one missing mart figure is not a reason
  // to drop the caveat or the KPI mart's own count.
  assert.match(text, /986 of 1,651/);
});

// -------------------------------------------------------------------- the limitations

test("every limitation names where in the console it is visible", () => {
  const pages = new Set(["index.html", "kev.html", "products.html", "analytics.html"]);
  for (const item of LIMITATIONS) {
    assert.ok(item.title, `${item.id} has no title`);
    assert.ok(item.where?.label, `${item.id} says nothing about where it shows`);
    assert.ok(pages.has(item.where.href), `${item.id} points at ${item.where.href}`);
  }
});

test("the five limitations the page inventory owes the reader are all here", () => {
  // #156's list: the has_patch_ref proxy (#146), the missing change history (#144), the
  // unscored-by-NVD cohort (#148 Q6), the mass-reindex suppression (#144), EPSS banding
  // (#146). The sixth, the CPE coverage gap, is the Products tab's own caveat indexed here.
  assert.deepEqual(LIMITATIONS.map((l) => l.id),
                   ["unscored", "patch", "changes", "restamps", "bands", "coverage"]);
});

test("the unscored cohort is counted, and split into the two things it conflated", () => {
  const text = textOf("unscored", ALL);
  assert.match(text, /82,000 of 350,507/);
  assert.match(text, /23\.4%/);
  // Issue 158: the overlap this section used to call "unquantified" is now a measured
  // column, so the prose states both halves exactly rather than bounding one of them.
  assert.match(text, /79,900/);
  assert.match(text, /2,100/);
  assert.ok(!/at least/i.test(text), "the count is exact now — no hedge");
  assert.ok(!/does not ingest/i.test(text), "the pipeline does ingest them now");
  // The caveat itself survives: the headline is still NVD-only, by choice.
  assert.match(text, /severity filter will not return/i);
});

test("the unscored section falls back rather than guessing on an older snapshot", () => {
  // A snapshot published before the split columns existed must not print a bare "undefined"
  // or imply a zero — it drops to the qualitative sentence.
  const [{ text }] = LIMITATIONS.filter((l) => l.id === "unscored");
  const older = text({ stats: { total_cves: 100, unscored_count: 20 } }).join(" ");
  assert.ok(!/undefined|NaN/.test(older));
  assert.match(older, /detail pane/);
});

test("the patch proxy states both ways it breaks, one of them measured", () => {
  const text = textOf("patch", ALL);
  // NVD only tags references during its own analysis phase, so an un-analysed CVE cannot
  // carry a patch tag at all — the measurable half of the proxy.
  assert.match(text, /50\.0%/);
  assert.match(text, /100/);
  // And the KEV backlog the console headlines, from the KPI mart.
  assert.match(text, /986 of 1,651/);
});

test("the suppression rule is printed off the endpoint that applied it", () => {
  const text = textOf("restamps", ALL);
  assert.match(text, /10×/);
  assert.match(text, /at least 5%/);
  assert.match(text, /2026-06-16 \(213,000 CVEs re-stamped\)/);
});

test("a rule missing half of itself is described without numbers, not with a broken one", () => {
  for (const rule of [{ median_factor: 10 }, { catalog_share: 0.05 }, {}, undefined]) {
    const text = textOf("restamps", { ...ALL, activity: { ...ACTIVITY, anomaly_rule: rule } });
    assert.ok(!/NaN|undefined/.test(text), `broken rule text for ${JSON.stringify(rule)}`);
    assert.match(text, /the two thresholds belong to the endpoint/);
  }
});

test("the event the rule exists for is documented whether or not it is still in the window", () => {
  // #156 asks for "the 06-16/17 mass-reindex anomaly handling" to be documented. The days
  // themselves fall out of the trailing window within weeks, and once they have, a page that
  // only lists what it is currently suppressing describes a rule with no cause. The event is
  // history — unlike a freshness mark it cannot stop being true — so it is stated outright.
  const quiet = textOf("restamps", { ...ALL, activity: { ...ACTIVITY, anomaly_days: [] } });
  assert.match(quiet, /No day in this snapshot's window/);
  assert.match(quiet, /2026-06-16 and 17/);
  assert.ok(!quiet.includes("213,000"), "nothing is claimed to be suppressed");
});

test("a limitation whose figures failed to load still states its rule", () => {
  // The prose is the point; the number is evidence for it. A slice that never landed must
  // not delete the caveat — it must only leave it unquantified (the rule kev.js's
  // rankingNote set: never a `?? 0` that would report a measured zero).
  for (const item of LIMITATIONS) {
    const text = item.text({}).join(" ");
    assert.ok(text.length > 80, `${item.id} says nothing without its data`);
    assert.ok(!/undefined|NaN|null/.test(text), `${item.id} leaks a missing value: ${text}`);
  }
});

test("the suppression rule falls back to no numbers rather than to invented ones", () => {
  const text = textOf("restamps", { ...ALL, activity: null });
  assert.ok(!text.includes("10 ×") && !/\b5%/.test(text),
            "the thresholds are the endpoint's and are not restated here");
});

// ------------------------------------------------------------------------ the rendering

test("the document renders every limitation, and the panels it has data for", () => {
  const html = documentHTML(ALL);
  for (const item of LIMITATIONS) assert.ok(html.includes(item.title), item.id);
  assert.ok(html.includes("20260722T041100Z-17efcf3d"), "the snapshot id is not stated");
  assert.ok(html.includes("weakness_mart"));
  assert.ok(html.includes("cve_catalog_mart"));
});

test("a failed slice says so where its data would have been", () => {
  const html = documentHTML({ failed: { health: true, bundle: true }, now: new Date() });
  assert.match(html, /could not be loaded/);
  // And a slice merely still in flight is a different statement.
  assert.match(documentHTML({ failed: {}, now: new Date() }), /Loading/);
});

test("served text is escaped before it reaches the page", () => {
  // Mart and dataset names originate in the pipeline, but the console's standing rule is
  // that anything data-derived is escaped on the way into HTML (common.js's esc).
  const html = documentHTML({
    ...ALL,
    index: { ...INDEX, datasets: [{ name: "<script>x</script>", format: "parquet",
                                    row_count: 1, url: "/bundle/a/marts/b.parquet" }] },
  });
  assert.ok(!html.includes("<script>x</script>"));
  assert.ok(html.includes("&lt;script&gt;"));
});

test("the limitations render as panels with their where-line linked", () => {
  const html = limitationsHTML(ALL);
  assert.match(html, /<a href="kev\.html"/);
  assert.match(html, /<a href="index\.html"/);
});

test("every limitation that reads a call names the slice key that fills it", () => {
  // The keys the page registers with sliceLoader. A limitation naming one the page does not
  // load — or the page renaming a key from under it — would silently stop that limitation
  // ever saying its figures could not be loaded, which is the one thing this page must not
  // get wrong about itself.
  const keys = new Set(["health", "stats", "methodology", "exploitability", "activity"]);
  for (const item of LIMITATIONS) {
    for (const key of item.needs ?? []) {
      assert.ok(keys.has(key), `${item.id} needs an unknown slice "${key}"`);
    }
  }
});

test("a limitation whose call failed says so, and keeps saying what it says", () => {
  // Without this, a caveat that could not load its measure reads exactly like one nothing
  // measures — and telling those two apart is the entire subject of this page.
  const html = limitationsHTML({ ...ALL, stats: null, exploitability: null,
                                 failed: { stats: true, exploitability: true } });
  assert.match(html, /could not be loaded/);
  assert.match(html, /What it says still holds/);
  assert.match(html, /no reference that NVD tagged as a patch/);
  // A limitation with nothing to load never claims a failure it cannot have.
  const clean = limitationsHTML({ ...ALL, failed: { stats: true } });
  const bands = clean.slice(clean.indexOf("An EPSS band is coarser"));
  assert.ok(!bands.includes("could not be loaded"));
});
