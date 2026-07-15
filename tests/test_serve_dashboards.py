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
* third-party JS comes only from the pinned CDN allowlist,
* page responses ride the same snapshot-ETag / no-cache contract as the API.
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
PAGES = {
    "index.html": {"headline_stats_mart", "recent_activity_mart"},
    "severity-trends.html": {"severity_trends_mart"},
    "weaknesses.html": {"weakness_mart"},
    "remediation.html": {"remediation_mart", "kev_deadline_mart"},
    "vendors.html": {"vendor_risk_mart"},
    "methodology.html": {"cvss_methodology_mart", "exploitability_mart"},
}

_META_DATASETS = re.compile(
    r'<meta\s+name="datasets"\s+content="([^"]*)"', re.IGNORECASE)

# The only origin pages may load third-party assets from (pinned-version jsDelivr URLs).
_CDN_PREFIX = "https://cdn.jsdelivr.net/npm/"


@pytest.fixture
def client(serve_root):  # noqa: F811 — pytest fixture injection
    with TestClient(create_app(serve_root)) as c:
        yield c


def _page(client, name):
    r = client.get(f"/dashboards/{name}")
    assert r.status_code == 200, name
    assert r.headers["content-type"].startswith("text/html"), name
    return r.text


def test_dashboards_root_serves_the_overview(client):
    r = client.get("/dashboards/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")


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


def test_pages_never_hardcode_bundle_urls_or_snapshot_ids(client):
    # Discovery is downloads-index-only: a page carrying a literal /bundle/ URL would pin
    # a snapshot id and break on the next publish.
    for name in PAGES:
        assert "/bundle/" not in _page(client, name), name


def test_pages_load_third_party_assets_only_from_the_pinned_cdn(client):
    for name in PAGES:
        html = _page(client, name)
        for url in re.findall(r'https://[^\s"\'`)]+', html):
            assert url.startswith(_CDN_PREFIX), f"{name}: unexpected external URL {url}"
            # Pinned: the package spec must carry an explicit @<version>.
            assert re.match(rf"{re.escape(_CDN_PREFIX)}[^/]+@\d", url), (
                f"{name}: unpinned CDN URL {url}")


def test_shared_assets_are_served(client):
    assert client.get("/dashboards/common.js").status_code == 200
    assert client.get("/dashboards/style.css").status_code == 200


def test_pages_carry_the_snapshot_etag_and_revalidate_to_304(client):
    snapshot_id = client.get("/health").json()["snapshot_id"]
    r = client.get("/dashboards/severity-trends.html")
    assert r.headers["ETag"] == f'"{snapshot_id}"'
    assert r.headers["Cache-Control"] == "public, no-cache"
    assert client.get("/dashboards/severity-trends.html",
                      headers={"If-None-Match": f'"{snapshot_id}"'}).status_code == 304


def test_pages_are_served_even_before_a_snapshot_is_published(tmp_path):
    # The pages are static files: they must load (and show their own empty state at
    # runtime) even when nothing is published yet, rather than 503ing like data routes.
    with TestClient(create_app(str(tmp_path / "empty"))) as c:
        r = c.get("/dashboards/index.html")
        assert r.status_code == 200
