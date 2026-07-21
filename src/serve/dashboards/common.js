/* Shared dashboard runtime (issue 138).
 *
 * The Layer-3 contract, exercised as designed: discover datasets through the downloads
 * index (never a hardcoded snapshot id), query the snapshot's Parquet in-browser with
 * DuckDB-WASM over HTTP range reads, render with ECharts. Pages import { boot } and
 * receive a ready context: a query() over registered mart views, an api() for the read
 * API's JSON endpoints, the freshness marks, and theme-aware chart helpers reading the
 * palette custom properties from style.css.
 *
 * DuckDB-WASM boots ONLY for pages that declare bundle datasets (issue 151): a page whose
 * <meta name="datasets"> is empty answers everything from the JSON API, so it never pays
 * the 35 MB wasm load — in-browser SQL is kept only where it genuinely earns it.
 */

/* DuckDB-WASM and ECharts are vendored same-origin under ./vendor/ (see vendor/README.md),
 * not pulled from a CDN. A missing CDN at load time was the whole blank-dashboards bug
 * (#142): on a machine with DNS outages the import below threw before the page painted. All
 * three vendored URLs resolve relative to this module so the pages work under any mount path
 * and on a separate static host. */
const VENDOR = new URL("./vendor/", import.meta.url);
const DUCKDB_MODULE = new URL("duckdb-browser.bundled.mjs", VENDOR).href;
const DUCKDB_WORKER = new URL("duckdb-browser-eh.worker.js", VENDOR).href;
const DUCKDB_WASM = new URL("duckdb-eh.wasm", VENDOR).href;

// Severity display order + palette roles (ordinal ramp; unscored = labeled neutral).
export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

/* Where the read API lives. Default: same origin (the API serves these pages). To drop
 * this directory onto a separate static host, set <meta name="api-base"> to the API's
 * origin — discovery and dataset URLs then resolve against it. */
export function apiBase() {
  return document.querySelector('meta[name="api-base"]')?.content || location.origin;
}

/* Escape data-derived text before it lands in HTML (tables, tooltips). Mart values
 * originate in third-party feeds (NVD, MITRE, CISA), so they are untrusted in the
 * browser even though the pipeline stores them verbatim. */
export function esc(value) {
  return String(value)
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

export function palette() {
  return {
    series1: cssVar("--series-1"),
    series2: cssVar("--series-2"),
    patched: cssVar("--patched"),
    unpatched: cssVar("--unpatched"),
    statusCritical: cssVar("--status-critical"),
    severity: {
      CRITICAL: cssVar("--sev-critical"),
      HIGH: cssVar("--sev-high"),
      MEDIUM: cssVar("--sev-medium"),
      LOW: cssVar("--sev-low"),
      Unscored: cssVar("--sev-unscored"),
    },
    ink: {
      primary: cssVar("--text-primary"),
      secondary: cssVar("--text-secondary"),
      muted: cssVar("--text-muted"),
      grid: cssVar("--grid"),
      axis: cssVar("--axis"),
      surface: cssVar("--surface-1"),
    },
  };
}

/* Base ECharts option fragments: recessive grid/axes, ink from the palette roles,
 * tooltip on by default (the hover layer ships with every chart). */
export function baseOption() {
  const ink = palette().ink;
  return {
    textStyle: { color: ink.secondary, fontFamily: "system-ui, sans-serif" },
    grid: { left: 8, right: 16, top: 32, bottom: 8, containLabel: true },
    tooltip: {
      trigger: "axis",
      backgroundColor: ink.surface,
      borderColor: ink.grid,
      textStyle: { color: ink.primary, fontSize: 12.5 },
    },
    legend: { top: 0, textStyle: { color: ink.secondary }, icon: "roundRect" },
    xAxis: {
      axisLine: { lineStyle: { color: ink.axis } },
      axisTick: { show: false },
      axisLabel: { color: ink.muted },
      splitLine: { show: false },
    },
    yAxis: {
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: ink.muted },
      splitLine: { lineStyle: { color: ink.grid } },
    },
  };
}

export function makeChart(el, option) {
  const chart = echarts.init(el, null, { renderer: "canvas" });
  chart.setOption(option);
  new ResizeObserver(() => chart.resize()).observe(el);
  return chart;
}

/* One <details> table view per chart — the always-available non-color reading. */
export function renderTable(container, columns, rows, { summary = "View data" } = {}) {
  const details = document.createElement("details");
  details.className = "data-table";
  const head = columns.map((c) => `<th>${esc(c)}</th>`).join("");
  const body = rows
    .map((r) => `<tr>${columns.map((c) =>
      `<td>${r[c] === null || r[c] === undefined ? "—" : esc(r[c])}</td>`).join("")}</tr>`)
    .join("");
  details.innerHTML = `<summary>${summary} (${rows.length} rows)</summary>` +
    `<div class="scroll"><table class="data"><thead><tr>${head}</tr></thead>` +
    `<tbody>${body}</tbody></table></div>`;
  container.appendChild(details);
}

export function severityChip(severity) {
  const known = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const cls = known.includes(severity) ? severity.toLowerCase() : "none";
  return `<span class="chip ${cls}">${severity ? esc(severity) : "Unscored"}</span>`;
}

/* A per-CVE drill-down link into the read API (detail endpoint). */
export function cveLink(cveId) {
  const href = `${apiBase()}/cves/${encodeURIComponent(cveId)}`;
  return `<a href="${esc(href)}">${esc(cveId)}</a>`;
}

function toPlain(value) {
  if (typeof value === "bigint") return Number(value);
  if (value instanceof Date) return value.toISOString().slice(0, 10);
  if (value === null || value === undefined) return null;
  return value;
}

async function initDuckDB() {
  const duckdb = await import(DUCKDB_MODULE);
  // A hand-built bundle descriptor pointing at the vendored worker+wasm, replacing
  // selectBundle(getJsDelivrBundles()) whose URLs are hardcoded to the CDN. The `eh`
  // (exception-handling) bundle is single-threaded, so pthreadWorker is null.
  const bundle = { mainModule: DUCKDB_WASM, mainWorker: DUCKDB_WORKER, pthreadWorker: null };
  const workerUrl = URL.createObjectURL(new Blob(
    [`importScripts("${bundle.mainWorker}");`], { type: "text/javascript" }));
  const worker = new Worker(workerUrl);
  // A DuckDB worker fault (a crash after instantiation, a failed importScripts) fires an
  // `error` event on the Worker instance — it does NOT reliably reach window.onerror or
  // reject an awaited conn.query(), the exact gap #145 called out. Catch it at the source
  // so it too becomes a visible banner rather than a silently-dead page.
  worker.addEventListener("error", (event) =>
    showBanner(`Database engine error: ${event.message || "worker failed"}`));
  const db = new duckdb.AsyncDuckDB(
    new duckdb.ConsoleLogger(duckdb.LogLevel.WARNING), worker);
  await db.instantiate(bundle.mainModule, bundle.pthreadWorker);
  URL.revokeObjectURL(workerUrl);
  return db.connect();
}

/* The one error surface for every page (map requirement #2). Exported so the console
 * shell (issue 152) reports through the same element and the same contract rather than
 * growing a second, differently-behaved banner. */
export function showBanner(text) {
  const banner = document.querySelector(".banner");
  if (banner) {
    banner.textContent = text;
    banner.classList.add("visible");
  }
}

/* No failure may leave a silently-bare page (map requirement #2). Three nets cover it:
 * boot()'s try/catch (the load/render path), the worker's own `error` listener in
 * initDuckDB (DuckDB engine faults, which reach neither boot's await nor window.onerror),
 * and these window-level handlers as the last-resort backstop for anything else — an
 * uncaught error or stray rejection outside the structured path. Registered once at load.
 *
 * Guarded on `window` existing so the module's pure helpers (esc, and through them the
 * console shell's string primitives) can be imported under `node --test` — see
 * tests/js/shell.test.mjs. In a browser the guard is always true. */
if (typeof window !== "undefined") {
  window.addEventListener("error", (event) =>
    showBanner(`Unexpected error: ${event.message || event.error?.message || event.error}`));
  window.addEventListener("unhandledrejection", (event) =>
    showBanner(`Unexpected error: ${event.reason?.message || event.reason}`));
}

function setFreshness(index) {
  const el = document.querySelector(".freshness");
  if (!el) return;
  const f = index.freshness || {};
  const marks = [
    f.max_published_date && `CVEs to ${f.max_published_date}`,
    f.epss_score_date && `EPSS ${f.epss_score_date}`,
    f.kev_catalog_date && `KEV ${f.kev_catalog_date}`,
  ].filter(Boolean).join(" · ");
  el.textContent =
    `Data as of ${index.build_timestamp} · ${marks} · snapshot ${index.snapshot_id}`;
}

/* Discover the current snapshot's datasets, register the page's declared marts as
 * DuckDB views over their versioned Parquet URLs, and hand the page a query(). */
export async function boot(render) {
  // The WHOLE path is guarded, not just render(): #142 showed initDuckDB() throwing here —
  // outside the old render-only try/catch — is what painted a bare page. Any failure from
  // the /downloads fetch through the final render now becomes a visible banner.
  try {
    // Re-resolve palette-derived chart ink when the OS theme flips.
    matchMedia("(prefers-color-scheme: dark)")
      .addEventListener("change", () => location.reload());

    const response = await fetch(new URL("/downloads", apiBase()));
    if (!response.ok) {
      showBanner("No data snapshot is published yet — charts will appear after the " +
        "first pipeline publish (python -m src.publish).");
      return;
    }
    const index = await response.json();
    setFreshness(index);

    const declared = (document.querySelector('meta[name="datasets"]')?.content || "")
      .split(",").map((s) => s.trim()).filter(Boolean);
    const urls = Object.fromEntries(index.datasets
      .filter((d) => d.format === "parquet")
      .map((d) => [d.name, new URL(d.url, apiBase()).href]));
    const missing = declared.filter((name) => !urls[name]);
    if (missing.length) {
      showBanner(`This page's datasets are missing from the snapshot: ${missing.join(", ")}`);
      return;
    }

    // The wasm engine boots only when the page actually declared bundle datasets
    // (issue 151) — a JSON-API-only page skips the 35 MB load entirely.
    let conn = null;
    if (declared.length) {
      conn = await initDuckDB();
      for (const name of declared) {
        await conn.query(
          `CREATE VIEW ${name} AS SELECT * FROM read_parquet('${urls[name]}')`);
      }
    }

    const query = async (sql) => {
      if (!conn) {
        throw new Error("query() needs bundle datasets declared in <meta name=\"datasets\">");
      }
      const table = await conn.query(sql);
      return table.toArray().map((row) => {
        const obj = {};
        for (const [key, value] of Object.entries(row.toJSON())) obj[key] = toPlain(value);
        return obj;
      });
    };

    /* A read-API JSON fetch on the same failure contract as everything else in boot():
     * a non-OK response throws, so it surfaces as the visible banner (map req #2),
     * never a silently-empty chart. */
    const api = async (path) => {
      const r = await fetch(new URL(path, apiBase()));
      if (!r.ok) throw new Error(`API request failed: ${path} (HTTP ${r.status})`);
      return r.json();
    };

    await render({ query, api, index });
  } catch (err) {
    showBanner(`Failed to load dashboard: ${err.message}`);
    console.error(err);
  }
}
