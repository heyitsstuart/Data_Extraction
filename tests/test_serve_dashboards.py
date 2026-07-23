"""Contract tests for the static dashboard pages (issue 138) — HTTP seam only.

The dashboards are the first real consumer of the Layer-3 contract: static HTML/JS pages
served by the read API that discover datasets through the downloads index at runtime and
query the snapshot's Parquet in-browser via DuckDB-WASM. By decision (issue 138) there is
no browser automation — chart rendering is unasserted. What IS pinned here are the
contracts the pages depend on:

* every page is served (plain static files, present even before a snapshot exists),
* each page declares its dataset dependencies in a machine-readable ``<meta
  name="datasets">`` tag, and every declared dataset is published in the downloads index
  (so renaming or dropping a mart fails CI instead of silently breaking a public page),
* pages never hardcode snapshot ids or bundle URLs — discovery is downloads-index-only,
* pages load NO third-party assets — ECharts and DuckDB-WASM are vendored same-origin
  (issue #145), because a CDN unreachable at load time was the blank-dashboards bug (#142),
* page responses stay publicly cacheable but always-revalidated, and are validated by
  their own content rather than by the snapshot id (issue 162) — their bytes have nothing
  to do with which snapshot is current.
"""

import os
import re

import pytest
from fastapi.testclient import TestClient

from src.serve.app import create_app

# Reuse the published-snapshot fixture machinery from the products tests: a real (tiny)
# warehouse published into a temp serve root. The dashboards only need the downloads
# index, which lists every registered mart regardless of fixture content.
from tests.test_serve_products import serve_root  # noqa: F401  (pytest fixture)

# Every dashboard page and the mart datasets it declares. This list is the test's own
# statement of the site's information architecture (issue 138's six pages); the pages'
# meta tags must agree with the downloads index, and this keeps the page set explicit.
#
# index.html, remediation.html and methodology.html are NOT here: the overview (issue 153),
# the KEV worklist (issue 154) and Methodology (issue 156) are retired and those files are
# now forwarding addresses into the console, carrying no datasets and no charts of their own.
# The remaining three retire the same way in #157, which folds them into Analytics.
PAGES = {
    "severity-trends.html": {"severity_trends_mart"},
    "weaknesses.html": {"weakness_mart"},
    # vendors.html declares NO bundle datasets (issue 151): its top-20 comes from the
    # bounded /aggregates/vendors JSON endpoint, not an in-browser scan of the 120k-row
    # vendor_risk_mart Parquet. The empty declaration is the page's statement that it
    # boots without DuckDB-WASM.
    "vendors.html": set(),
}

_META_DATASETS = re.compile(
    r'<meta\s+name="datasets"\s+content="([^"]*)"', re.IGNORECASE)

# Any absolute http(s) URL — the pages must carry none (issue #145: no external origin at
# load time). Compiled once, like _META_DATASETS, and reused across the tests below.
_EXTERNAL_URL = re.compile(r'https?://[^\s"\'`)]+')

# Third-party JS the pages depend on, vendored same-origin under /dashboards/vendor/
# (issue #145), mapped to the content-type substring each must be served with. The pages
# load these instead of any CDN.
_VENDORED_ASSETS = {
    "vendor/echarts.min.js": "javascript",
    "vendor/duckdb-browser.bundled.mjs": "javascript",
    "vendor/duckdb-browser-eh.worker.js": "javascript",
    "vendor/duckdb-eh.wasm": "application/wasm",
}


@pytest.fixture
def client(serve_root):  # noqa: F811 — pytest fixture injection
    with TestClient(create_app(serve_root)) as c:
        yield c


def _page(client, name):
    r = client.get(f"/dashboards/{name}")
    assert r.status_code == 200, name
    assert r.headers["content-type"].startswith("text/html"), name
    return r.text


# The legacy pages retired into console tabs, and the tab each one forwards to. Their URLs
# are ones people already have — and the pages still standing link to them in their own nav
# — so they keep answering, as forwarding addresses rather than dead pages.
RETIRED = {
    "/dashboards/": "console/index.html",          # the overview (issue 153)
    "/dashboards/index.html": "console/index.html",
    "/dashboards/remediation.html": "console/kev.html",   # Remediation & KEV (issue 154)
    "/dashboards/methodology.html": "console/methodology.html",   # Methodology (issue 156)
}


def test_retired_dashboards_forward_to_the_console(client):
    for path, target in RETIRED.items():
        r = client.get(path)
        assert r.status_code == 200, path
        assert r.headers["content-type"].startswith("text/html"), path
        assert target in r.text, path
        # A static redirect, so it still works when this directory is dropped onto a
        # static host with no API in front of it.
        assert 'http-equiv="refresh"' in r.text, path
        # And it is a forwarding address, not a second copy of the page: no charts, no
        # datasets, nothing left to drift from the tab that replaced it.
        assert _META_DATASETS.search(r.text) is None, path
        assert "echarts" not in r.text, path


def test_every_dashboard_page_is_served(client):
    for name in PAGES:
        _page(client, name)


def test_unknown_dashboard_page_is_404(client):
    assert client.get("/dashboards/nonesuch.html").status_code == 404


def test_pages_declare_their_datasets_and_the_downloads_index_serves_them(client):
    published = {d["name"] for d in client.get("/downloads").json()["datasets"]
                 if d["format"] == "parquet"}
    for name, expected in PAGES.items():
        html = _page(client, name)
        m = _META_DATASETS.search(html)
        assert m, f"{name} carries no <meta name='datasets'> declaration"
        declared = {d.strip() for d in m.group(1).split(",") if d.strip()}
        assert declared == expected, name
        assert declared <= published, (
            f"{name} depends on datasets missing from the downloads index: "
            f"{declared - published}")


def test_declared_dataset_files_honor_the_bundle_contract(client):
    # The pages' in-browser DuckDB-WASM reads depend on the bundle files behind the
    # downloads index honoring CORS + range reads + immutable caching. Pin that contract
    # for every dataset a page declares, not just an arbitrary sample.
    downloads = client.get("/downloads").json()
    by_name = {d["name"]: d["url"] for d in downloads["datasets"]
               if d["format"] == "parquet"}
    for name in sorted(set().union(*PAGES.values())):
        r = client.get(by_name[name], headers={"Range": "bytes=0-63"})
        assert r.status_code == 206, name
        assert r.headers["Access-Control-Allow-Origin"] == "*", name
        assert "immutable" in r.headers["Cache-Control"], name
        assert r.headers["Accept-Ranges"] == "bytes", name


def test_downloads_index_is_cors_readable(client):
    # Discovery itself must be fetchable from a dashboard hosted on another origin —
    # the bundle files were already CORS-open, but the index they're discovered through
    # is the first request a cross-origin page makes.
    r = client.get("/downloads")
    assert r.headers["Access-Control-Allow-Origin"] == "*"


def test_vendors_page_uses_the_bounded_aggregate_not_the_bundle(client):
    # Issue 151: the vendors consumer is pointed at the bounded server-side top-N — the
    # page fetches /aggregates/vendors (~20 rows) and never names the mart it used to
    # range-read in-browser (prototype finding #6: 120,763 rows to draw 20 bars).
    html = _page(client, "vendors.html")
    assert "/aggregates/vendors" in html
    assert "vendor_risk_mart" not in html


def test_pages_never_hardcode_bundle_urls_or_snapshot_ids(client):
    # Discovery is downloads-index-only: a page carrying a literal /bundle/ URL would pin
    # a snapshot id and break on the next publish.
    for name in PAGES:
        assert "/bundle/" not in _page(client, name), name


def test_pages_load_no_third_party_assets(client):
    # #145: the pages must reach no external origin at load time — the CDN dependency was
    # the whole blank-dashboards bug. Every asset is vendored same-origin, so no page may
    # carry an absolute http(s):// URL at all.
    for name in PAGES:
        html = _page(client, name)
        external = _EXTERNAL_URL.findall(html)
        assert external == [], f"{name}: external URLs present: {external}"
        # ECharts specifically loads from the vendored path, not a CDN.
        assert "vendor/echarts.min.js" in html, f"{name}: ECharts not loaded from vendor/"


def test_vendored_libraries_are_served(client):
    # The vendored libs are the fix for #142 — they must actually be served (same-origin,
    # sensible content types) so no page silently falls back to a missing CDN.
    for asset, content_type in _VENDORED_ASSETS.items():
        r = client.get(f"/dashboards/{asset}")
        assert r.status_code == 200, asset
        assert r.content, asset
        assert content_type in r.headers["content-type"], asset


def test_shared_assets_are_served(client):
    common = client.get("/dashboards/common.js")
    assert common.status_code == 200
    assert client.get("/dashboards/style.css").status_code == 200
    # common.js owns the DuckDB-WASM load; it must not reach a CDN either (#145).
    assert _EXTERNAL_URL.findall(common.text) == []


def test_pages_are_validated_by_their_content_not_the_snapshot(client):
    # Issue 162: a page carries no snapshot data — it discovers everything through
    # /downloads at runtime — so the snapshot id is not a validator for it. Stamping it
    # answered 304 for a file that HAD changed and 200 for 37 MB of vendored library that
    # had not. The pages keep the `no-cache` half of the contract and are validated by
    # their bytes; tests/test_serve_static.py pins the hashing itself.
    snapshot_id = client.get("/health").json()["snapshot_id"]
    r = client.get("/dashboards/severity-trends.html")
    assert r.headers["ETag"] != f'"{snapshot_id}"'
    assert r.headers["Cache-Control"] == "public, no-cache"
    assert client.get("/dashboards/severity-trends.html",
                      headers={"If-None-Match": r.headers["ETag"]}).status_code == 304
    # And the stale snapshot-id validator a client cached before this fix must not be
    # honoured — it says nothing about the file.
    assert client.get("/dashboards/severity-trends.html",
                      headers={"If-None-Match": f'"{snapshot_id}"'}).status_code == 200


def test_the_vendored_libraries_validator_is_independent_of_the_snapshot(client):
    # The reason the validator is a content hash: these are the heaviest files on the site
    # (35 MB of duckdb-eh.wasm) and their bytes change only when the vendored version does.
    # Tying them to the snapshot id re-sent all of it on every publish. Nothing about their
    # ETag may mention the snapshot, and a client holding it must get a 304.
    snapshot_id = client.get("/health").json()["snapshot_id"]
    for asset in _VENDORED_ASSETS:
        r = client.get(f"/dashboards/{asset}")
        assert r.headers["ETag"] != f'"{snapshot_id}"', asset
        assert snapshot_id not in r.headers["ETag"], asset
        assert client.get(f"/dashboards/{asset}",
                          headers={"If-None-Match": r.headers["ETag"]}).status_code == 304


def test_pages_are_served_even_before_a_snapshot_is_published(tmp_path):
    # The pages are static files: they must load (and show their own empty state at
    # runtime) even when nothing is published yet, rather than 503ing like data routes.
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        r = c.get("/dashboards/severity-trends.html")
        assert r.status_code == 200
