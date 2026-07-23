"""Contract tests for the legacy dashboard URLs (issue 138) — HTTP seam only.

The six dashboards were the first consumer of the Layer-3 contract: static pages that
discovered datasets through the downloads index and queried the snapshot's Parquet
in-browser via DuckDB-WASM. **All six are now retired** into the security-ops console's
five tabs (#152–#157) — the last three, severity trends / weaknesses / vendors, by the
Analytics tab (#157) — so what this module pins is no longer a page family but the promises
those URLs still have to keep:

* every legacy URL still answers, as a forwarding address into the tab that replaced it —
  these are URLs people already hold, and a static ``http-equiv="refresh"`` keeps working
  when this directory is dropped onto a host with no API in front of it,
* a forwarding address is not a second copy of the page: no datasets, no charts, nothing
  left to drift from the tab it points at,
* the shared runtime and the vendored libraries the console still loads are served
  same-origin with sensible content types (issue #145 — a CDN unreachable at load time was
  the blank-dashboards bug, #142),
* the bundle files behind the downloads index keep the CORS + range-read + immutable
  caching contract, which is what any in-browser DuckDB-WASM consumer depends on,
* responses stay publicly cacheable but always-revalidated, and are validated by their own
  content rather than by the snapshot id (issue 162) — their bytes have nothing to do with
  which snapshot is current.

The console's own pages are pinned by tests/test_serve_console.py.
"""

import re

import pytest
from fastapi.testclient import TestClient

from src.serve.app import create_app

# Reuse the published-snapshot fixture machinery from the products tests: a real (tiny)
# warehouse published into a temp serve root. The dashboards only need the downloads
# index, which lists every registered mart regardless of fixture content.
from tests.test_serve_products import serve_root  # noqa: F401  (pytest fixture)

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


# Every legacy dashboard URL and the console tab it forwards to. All six are here now that
# #157 has retired the last three: these are URLs people already have, so they keep
# answering as forwarding addresses rather than becoming dead pages.
RETIRED = {
    "/dashboards/": "console/index.html",          # the overview (issue 153)
    "/dashboards/index.html": "console/index.html",
    "/dashboards/remediation.html": "console/kev.html",   # Remediation & KEV (issue 154)
    "/dashboards/methodology.html": "console/methodology.html",   # Methodology (issue 156)
    # Folded into the Analytics tab (issue 157), which draws all three readings as one
    # document: the whole severity series, the Top-25 CWE cut, and the Top-20 products.
    "/dashboards/severity-trends.html": "console/analytics.html",
    "/dashboards/weaknesses.html": "console/analytics.html",
    "/dashboards/vendors.html": "console/analytics.html",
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
        # And it reaches no external origin either: a redirect page is still a page, and
        # #145's rule is about every byte this directory serves.
        assert _EXTERNAL_URL.findall(r.text) == [], path
        assert "/bundle/" not in r.text, path


def test_unknown_dashboard_page_is_404(client):
    assert client.get("/dashboards/nonesuch.html").status_code == 404


def test_every_published_dataset_file_honors_the_bundle_contract(client):
    # No page range-reads Parquet in the browser any more — the console answers from the
    # JSON API (#151) — but the bundle is still published for anyone who wants a mart whole,
    # and DuckDB-WASM over HTTP is what "whole" means to a browser. The contract that makes
    # that possible is CORS + range reads + immutable caching, pinned for every published
    # dataset rather than for a sample.
    datasets = [d for d in client.get("/downloads").json()["datasets"]
                if d["format"] == "parquet"]
    assert datasets, "the snapshot publishes no Parquet datasets at all"
    for dataset in datasets:
        name = dataset["name"]
        r = client.get(dataset["url"], headers={"Range": "bytes=0-63"})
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
    # Issue 162: these files carry no snapshot data — a forwarding address carries nothing
    # at all — so the snapshot id is not a validator for them. Stamping it answered 304 for
    # a file that HAD changed and 200 for 37 MB of vendored library that had not. They keep
    # the `no-cache` half of the contract and are validated by their bytes;
    # tests/test_serve_static.py pins the hashing itself.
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
    # These are static files: they must answer (and forward) even when nothing is published
    # yet, rather than 503ing like the data routes. A reader following an old link before
    # the first publish still reaches the console.
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        r = c.get("/dashboards/severity-trends.html")
        assert r.status_code == 200
