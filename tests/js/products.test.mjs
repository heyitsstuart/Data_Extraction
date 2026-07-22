/* Unit tests for the Products tab's own rules (issue 155).
 *
 * The tab is the shell's split-pane workbench (#152) over /products/suggest and
 * /products/lookup — "is my version of product X affected?", the site's single most common
 * question (#127). What is specific to it, and therefore tested here, is the reading the
 * other two workbench tabs have no need for: the **version window**, and what it takes to
 * turn the lookup mart's (vendor, product, cve_id, window) grain into a list of CVEs.
 *
 * Everything value-in / value-out, like the shell's primitives; the DOM plumbing that joins
 * them is verified by hand in a real browser (issue 138's no-browser-automation decision).
 *
 * Run: node --test tests/js/*.test.mjs — or pytest, which drives these too.
 */

import test from "node:test";
import assert from "node:assert/strict";

import {
  PRODUCT_DIMENSIONS, versionWindowText, affectedRows, productEvidenceHTML, productRow,
  lookupSummary, productKpiTiles, suggestListHTML, queryFromUrl, urlWithQuery,
  productIdleHTML,
} from "../../src/serve/dashboards/console/products.js";
import { relativeChips } from "../../src/serve/dashboards/console/shell.js";

/* A lookup row as /products/lookup serves it: product_lookup_mart's columns. Note what is
 * NOT here — `description` and `known_ransomware_use`. The mart's grain is product-scoped
 * and its signals are folded off cve_fact, so the tab reads only what the mart carries. */
const ROW = {
  vendor: "acme", product: "alpha", version: "ANY", cve_id: "CVE-2024-0ALPHA",
  cpe_title: "Acme Alpha",
  version_start_including: "1.0", version_start_excluding: null,
  version_end_including: null, version_end_excluding: "2.0",
  base_score: 9.8, base_severity: "CRITICAL", is_kev: true, epss_score: 0.5,
  has_patch_ref: true, published_year: 2024,
};

const mart = (bounds) => ({ ...ROW, ...bounds });
const texts = (chips) => chips.map((c) => c.text);

// ---------------------------------------------------------------------- the version window

test("a window with range bounds reads as the bounds it actually carries", () => {
  // The four bounds are carried verbatim by the mart (#118) and the endpoint evaluates
  // coverage from them, so the row states the same four and never a prettified guess. The
  // excluding bounds are the values NOT covered, which is exactly what > and < say.
  assert.equal(versionWindowText(ROW), "≥ 1.0, < 2.0");
  assert.equal(versionWindowText(mart({
    version_start_including: null, version_start_excluding: "1.0",
    version_end_including: "2.0", version_end_excluding: null,
  })), "> 1.0, ≤ 2.0");
  // Open-ended either way: an absent bound is stated by its absence, not as 0 or infinity.
  assert.equal(versionWindowText(mart({ version_end_excluding: null })), "≥ 1.0");
  assert.equal(versionWindowText(mart({
    version_start_including: null, version_end_excluding: "10.0",
  })), "< 10.0");
});

test("a window with no range bounds is a single CPE, and says which kind", () => {
  // The endpoint's own rule: no bounds at all means the row is one CPE — the wildcard
  // affects the whole product, anything else is pinned to the exact token it names.
  const single = { version_start_including: null, version_start_excluding: null,
                   version_end_including: null, version_end_excluding: null };
  assert.equal(versionWindowText(mart({ ...single, version: "ANY" })), "all versions");
  assert.equal(versionWindowText(mart({ ...single, version: "3.1.4" })), "pinned 3.1.4");
  // A row the mart has no version token for claims neither: "all versions" would be an
  // assertion about coverage nobody made.
  assert.equal(versionWindowText(mart({ ...single, version: null })),
               "version not recorded");
});

// ------------------------------------------------------------- the mart grain -> a CVE list

test("the mart's window grain folds into one row per CVE, keeping every window", () => {
  // product_lookup_mart is one row per (vendor, product, cve_id, window), so a CVE that
  // affects two version ranges of one product arrives twice. The left pane is an
  // affected-CVE list — and two rows carrying the same cve_id would both select, and both
  // highlight, the one detail the right pane can show.
  const rows = affectedRows([
    mart({ version_start_including: "1.0", version_end_excluding: "2.0" }),
    mart({ version_start_including: "3.0", version_end_excluding: null }),
  ]);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].windows, ["≥ 1.0, < 2.0", "≥ 3.0"]);
  assert.equal(rows[0].cve_id, "CVE-2024-0ALPHA");
  assert.equal(rows[0].base_severity, "CRITICAL", "the folded signals survive the fold");
});

test("two mart rows that read as the same window are stated once", () => {
  // The grain distinguishes rows by their pinned `version` token too, so one CVE can arrive
  // twice with identical range bounds. Saying "≥ 1.0, < 2.0 · ≥ 1.0, < 2.0" would present a
  // storage detail as if it were two different answers to "is my version affected".
  const rows = affectedRows([mart({ version: "ANY" }), mart({ version: "1.5" })]);
  assert.deepEqual(rows[0].windows, ["≥ 1.0, < 2.0"]);
});

test("the list is ranked by danger, so the rank number means something", () => {
  // Ordered like the KEV worklist is (#146), minus the ransomware key this mart has no
  // column for: known-exploited first, then EPSS, then the CVSS base score, then the id.
  // The endpoint serves cve_id order, which is alphabetical — no ordering at all for an
  // operator asking which of these to fix first.
  const rows = affectedRows([
    mart({ cve_id: "CVE-2024-0001", is_kev: false, epss_score: 0.1, base_score: 9.9 }),
    mart({ cve_id: "CVE-2024-0002", is_kev: false, epss_score: 0.4, base_score: 2.0 }),
    mart({ cve_id: "CVE-2024-0003", is_kev: true, epss_score: 0.01, base_score: 1.0 }),
    mart({ cve_id: "CVE-2024-0004", is_kev: false, epss_score: null, base_score: 8.0 }),
  ]);
  assert.deepEqual(rows.map((r) => r.cve_id),
                   ["CVE-2024-0003", "CVE-2024-0002", "CVE-2024-0001", "CVE-2024-0004"]);
});

test("an unscored CVE ranks last but is never dropped or read as a zero", () => {
  // The coverage-gap cohort is the reason this mart keeps NULL signals rather than dropping
  // the row: a CVE nobody scored still affects your product.
  const rows = affectedRows([
    mart({ cve_id: "CVE-2024-0009", is_kev: null, epss_score: null, base_score: null,
             base_severity: null }),
    mart({ cve_id: "CVE-2024-0008", is_kev: false, epss_score: 0, base_score: 0 }),
  ]);
  assert.deepEqual(rows.map((r) => r.cve_id), ["CVE-2024-0008", "CVE-2024-0009"]);
  assert.ok(productRow(rows[0], { rank: 1 }).includes("0.0"),
            "a real zero prints as zero");
  assert.ok(productRow(rows[1], { rank: 2 }).includes("—"),
            "and an unscored one prints the em dash");
});

test("an empty lookup folds to an empty list rather than a row about nothing", () => {
  assert.deepEqual(affectedRows([]), []);
  assert.deepEqual(affectedRows(undefined), []);
});

// ------------------------------------------------------------------------------- the row

test("the row is the shell's, with the version window as its evidence line", () => {
  // Same identity line as every other tab — rank, id, signals, severity + CVSS — so a CVE
  // reads identically wherever it is met. Only the evidence differs: this tab's reason for
  // showing a row is the window, where the Console feed's is the EPSS meter.
  const [row] = affectedRows([ROW]);
  const html = productRow(row, { rank: 1, chips: [] });
  assert.match(html, /class="crow"/, "same row form, so selection works identically");
  assert.match(html, /data-cve-id="CVE-2024-0ALPHA"/);
  assert.ok(html.includes("9.8"), "the CVSS base score still rides beside severity");
  // Escaped, because every window goes through esc() — an exclusive upper bound is a literal
  // "<" and reaches the browser as one.
  assert.ok(html.includes("≥ 1.0, &lt; 2.0"), html);
});

test("a CVE affecting many windows shows the first few and counts the rest", () => {
  // The 470px navigator has room for a reading, not for an inventory: a third range chip
  // ran under the EPSS meter beside it in a real browser. The remainder is counted rather
  // than dropped, so the row never understates what it matched — real rows here carry up to
  // 117 windows.
  const many = affectedRows([1, 2, 3, 4, 5].map((n) =>
    mart({ version_start_including: `${n}.0`, version_end_excluding: `${n}.9` })));
  const html = productEvidenceHTML(many[0]);
  assert.ok(html.includes("≥ 1.0, &lt; 1.9") && html.includes("≥ 2.0, &lt; 2.9"), html);
  assert.ok(!html.includes("≥ 3.0"), "the third window is counted, not drawn");
  assert.ok(html.includes("+3 more"));
});

test("the window is escaped — it is third-party feed text reaching the browser", () => {
  const html = productEvidenceHTML(affectedRows([mart({
    version_start_including: '<img src=x onerror="alert(1)">', version_end_excluding: null,
  })])[0]);
  assert.ok(!html.includes("<img"), html);
  assert.ok(html.includes("&lt;img"));
});

// ------------------------------------------------------------------------ the dimensions

test("this tab chips no ransomware — the lookup mart carries no such column", () => {
  // Same rule the KEV worklist applies to is_kev: a dimension whose field does not exist
  // reads an absence, and an absence must not be rendered as a "no" (null-not-sentinel).
  assert.ok(!PRODUCT_DIMENSIONS.some((d) => d.key === "ransomware"));
  assert.deepEqual(PRODUCT_DIMENSIONS.map((d) => d.key).sort(),
                   ["kev", "patch", "severity"]);
});

test("KEV and the patch flag stay filter-relative, as everywhere else in the console", () => {
  const mixed = relativeChips(
    affectedRows([ROW, mart({ cve_id: "CVE-2024-00BETA", is_kev: false })]),
    PRODUCT_DIMENSIONS);
  assert.ok(texts(mixed.rows[0]).includes("KEV"));
  assert.ok(!texts(mixed.rows[1]).includes("KEV"));

  // A product whose every affecting CVE is known-exploited says it once, above the list.
  const allKev = relativeChips(
    affectedRows([ROW, mart({ cve_id: "CVE-2024-00BETA" })]), PRODUCT_DIMENSIONS);
  assert.deepEqual(allKev.rows, [[], []]);
  assert.ok(texts(allKev.header).includes("KEV"));
});

// ---------------------------------------------------------------------- the two questions

test("the summary says which of the two questions was answered", () => {
  // A blank version box and a filled one ask different things — "everything that ever
  // affected this product" versus "what covers what I am running" — and a count with no
  // statement of which one it answers is a number an operator can act wrongly on.
  const rows = affectedRows([ROW, mart({ cve_id: "CVE-2024-00BETA" })]);
  assert.match(lookupSummary({ vendor: "acme", product: "alpha", version: null }, rows),
               /2 CVEs have ever affected acme \/ alpha, at any version\./);
  assert.match(lookupSummary({ vendor: "acme", product: "alpha", version: "1.5" }, rows),
               /2 CVEs affect acme \/ alpha at version 1\.5\./);
  // Singular, because "1 CVEs" is the tell of a template nobody read the output of.
  assert.match(lookupSummary({ vendor: "acme", product: "alpha", version: "1.5" },
                             [rows[0]]), /^1 CVE affects /);
});

test("no product chosen is not the same statement as a product with no CVEs", () => {
  assert.equal(lookupSummary({ vendor: null, product: null, version: null }, []), "");
  assert.match(lookupSummary({ vendor: "acme", product: "alpha", version: "0.1" }, []),
               /No CVE in this snapshot affects acme \/ alpha at version 0\.1\./);
});

test("the summary escapes the product name it is handed", () => {
  // vendor/product arrive from the query string, so they are user input on this page.
  assert.ok(!lookupSummary({ vendor: "<b>", product: "x", version: null }, [ROW])
    .includes("<b>"));
});

// --------------------------------------------------------------------------- the KPI tiles

test("the tiles count the cohorts an operator would act on, and only what is known", () => {
  const rows = affectedRows([
    ROW,
    mart({ cve_id: "CVE-2024-0002", is_kev: false, has_patch_ref: false }),
    mart({ cve_id: "CVE-2024-0003", is_kev: null, has_patch_ref: null }),
  ]);
  const tiles = Object.fromEntries(productKpiTiles(rows).map((t) => [t.label, t.value]));
  assert.equal(tiles["Affected CVEs"], "3");
  // A NULL flag is unknown, and an unknown is not counted as a yes — nor as a no.
  assert.equal(tiles["Known exploited"], "1");
  assert.equal(tiles["No patch reference"], "1");
});

// -------------------------------------------------------------------------- the suggestions

test("suggestions are shown in the order the endpoint ranked them, with their counts", () => {
  // /products/suggest orders by cve_count DESC — the product the user probably means
  // first — so the list shows the count that ordering is built on rather than leaving the
  // order looking arbitrary.
  const html = suggestListHTML([
    { vendor: "acme", product: "alpha", cve_count: 12, kev_cve_count: 2 },
    { vendor: "acme corp", product: "big server", cve_count: 2, kev_cve_count: 0 },
  ]);
  assert.ok(html.indexOf("alpha") < html.indexOf("big server"));
  assert.ok(html.includes("12") && html.includes("acme corp"));
  // A product with no KEV CVEs is a real count of an empty cohort — but nothing worth a
  // chip, so the absence of the chip says it.
  assert.equal(html.match(/class="chip kev"/g).length, 1);
});

test("a suggestion carries the vendor and product a lookup needs, both escaped", () => {
  // /products/lookup requires BOTH names, so the row has to hand back both — free text in
  // the box cannot be looked up at all.
  const html = suggestListHTML([{ vendor: 'a"b', product: "<x>", cve_count: 1,
                                  kev_cve_count: 0 }]);
  assert.ok(html.includes("data-vendor=\"a&quot;b\""), html);
  assert.ok(!html.includes("<x>"));
});

test("an active suggestion is marked, so the keyboard can walk the list", () => {
  const items = [{ vendor: "a", product: "b", cve_count: 1, kev_cve_count: 0 },
                 { vendor: "a", product: "c", cve_count: 1, kev_cve_count: 0 }];
  assert.equal(suggestListHTML(items, { active: 1 }).match(/aria-selected="true"/g).length,
               1);
  assert.equal(suggestListHTML(items).match(/aria-selected="true"/g), null);
});

test("no suggestions says so, rather than leaving the box looking unresponsive", () => {
  assert.match(suggestListHTML([]), /No product matches/);
});

// ---------------------------------------------------------------------------- the deep link

test("the product query and the address bar are two views of one state", () => {
  const url = urlWithQuery("https://x/products.html",
                           { vendor: "acme corp", product: "big server", version: "1.5" });
  assert.deepEqual(queryFromUrl(new URL(url).search),
                   { vendor: "acme corp", product: "big server", version: "1.5" });
  // A URL naming no product is the tab's own empty state, not a lookup of "".
  assert.deepEqual(queryFromUrl(""), { vendor: null, product: null, version: null });
  assert.deepEqual(queryFromUrl("?vendor=acme&product=alpha"),
                   { vendor: "acme", product: "alpha", version: null });
});

test("an emptied version leaves the URL rather than pinning it to the empty string", () => {
  // ?version= would be a version query for "", which the endpoint reads as no version
  // anyway — so leaving it there is a link that says something it does not mean.
  const url = urlWithQuery("https://x/products.html?vendor=acme&product=alpha&version=1.5",
                           { vendor: "acme", product: "alpha", version: "" });
  assert.ok(!new URL(url).searchParams.has("version"), url);
});

test("the product query and the CVE selection do not overwrite each other", () => {
  // The shell owns ?cve= (map requirement 1) and this tab owns the other three, on the one
  // URL. Each must preserve what it does not own, or a deep link loses half of itself.
  const url = urlWithQuery("https://x/products.html?cve=CVE-2024-0ALPHA",
                           { vendor: "acme", product: "alpha", version: null });
  assert.equal(new URL(url).searchParams.get("cve"), "CVE-2024-0ALPHA");
});

// ----------------------------------------------------------------------------- the idle pane

test("the idle pane opens on the question, and says what a blank version means", () => {
  const html = productIdleHTML({ query: { vendor: null, product: null, version: null } });
  assert.match(html, /Is my version affected/i);
  assert.ok(!html.includes("Affected CVEs"), "no tiles before there is anything to count");
});

test("the idle pane always states the coverage gap, product chosen or not", () => {
  // The tab's one dangerous failure mode: ~58% of CVEs carry no affected-product data at
  // all, so "no CVEs affect this product" is never a clean bill of health. Unstated, an
  // empty list reads as safety.
  for (const query of [{ vendor: null, product: null, version: null },
                       { vendor: "acme", product: "alpha", version: "1.5" }]) {
    assert.match(productIdleHTML({ query, rows: affectedRows([ROW]) }),
                 /no affected-product data/i);
  }
});

test("a failed lookup says so where its data would have been", () => {
  // The shared contract: the banner says why, and the panel says so where the data is
  // missing — an empty box would read as "this product has no CVEs" (map requirement 2).
  const query = { vendor: "acme", product: "alpha", version: null };
  assert.match(productIdleHTML({ query, rows: null, failed: { lookup: true } }),
               /could not be loaded/);
  assert.match(productIdleHTML({ query, rows: null }), /Loading/);
});
