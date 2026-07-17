# Vendored dashboard libraries

These files are checked in so the dashboards load with **no third-party origin** at
render time — the fix for the blank-dashboards bug (issue #145 / diagnosis #142). On a
machine with DNS outages, the previous CDN loads (`cdn.jsdelivr.net`) threw before the page
painted, leaving bare chrome and no error. Everything the pages need now ships from this
directory, served same-origin by the `/dashboards` static mount.

Do not import these from a CDN again — that reintroduces the exact failure mode.

## Contents & provenance

| File | Source | Version |
| --- | --- | --- |
| `echarts.min.js` | npm `echarts`, `dist/echarts.min.js` (UMD, global `echarts`) | 5.5.1 |
| `duckdb-browser.bundled.mjs` | npm `@duckdb/duckdb-wasm` bundled with esbuild (arrow inlined) | 1.29.0 (apache-arrow 17.0.0) |
| `duckdb-browser-eh.worker.js` | npm `@duckdb/duckdb-wasm`, `dist/duckdb-browser-eh.worker.js` | 1.29.0 |
| `duckdb-eh.wasm` | npm `@duckdb/duckdb-wasm`, `dist/duckdb-eh.wasm` | 1.29.0 |

`common.js` loads these directly: ECharts via a same-origin `<script>` on each page,
DuckDB-WASM via `import('./vendor/duckdb-browser.bundled.mjs')` plus a hand-built bundle
descriptor pointing `mainModule`/`mainWorker` at the two files above — bypassing
`getJsDelivrBundles()`, which hardcodes CDN URLs.

The **`eh` (exception-handling) bundle** is the one the pages use; the `mvp` and
cross-origin-isolated (`coi`, threaded) bundles are intentionally not vendored.

## Regenerating (single-arch, offline-ready)

```sh
# ECharts UMD + DuckDB worker + wasm — straight from the npm tarballs
npm pack echarts@5.5.1
npm pack @duckdb/duckdb-wasm@1.29.0
tar -xzf echarts-5.5.1.tgz && tar -xzf duckdb-duckdb-wasm-1.29.0.tgz
cp package/dist/echarts.min.js               vendor/echarts.min.js
cp package/dist/duckdb-browser-eh.worker.js  vendor/duckdb-browser-eh.worker.js
cp package/dist/duckdb-eh.wasm               vendor/duckdb-eh.wasm

# DuckDB JS glue, bundled self-contained (apache-arrow is a bare import in the raw dist,
# which a browser can't resolve — esbuild inlines it into one file).
npm install @duckdb/duckdb-wasm@1.29.0 esbuild
echo 'export * from "@duckdb/duckdb-wasm";' > entry.mjs
npx esbuild entry.mjs --bundle --format=esm --platform=browser --target=es2020 \
  --legal-comments=none --outfile=vendor/duckdb-browser.bundled.mjs
```

`duckdb-eh.wasm` is ~35 MB; the four files total ~37 MB. If that weight in plain git
becomes a problem, moving `vendor/` to git-lfs is the natural next step (the repo does not
use lfs today).
