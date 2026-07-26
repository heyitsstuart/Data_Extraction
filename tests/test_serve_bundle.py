"""Tests for the downloads index + Layer-3 static bundle hosting (issue 128).

External behaviour only, through the in-process FastAPI test client over a published
snapshot fixture — the seam the API skeleton (issue 123) established. Covered here: the
downloads index derived from the manifest (every published mart file with row counts
and freshness — the per-CVE catalog included, since issue 175 retired the Layer-3 carve-out
that had made its 261 MB of exports unreachable), mart files served at
versioned immutable URLs with CORS + far-future cache headers, an HTTP range-read smoke
check standing in for DuckDB-WASM (partial 206 + a real DuckDB read of the served Parquet),
and versioned URLs staying immutable across a hot-swap. No network.
"""

import os
from datetime import datetime, timezone

import duckdb
import pytest
from fastapi.testclient import TestClient

from src.load.run_load import run_from_silver
from src.publish.snapshot import CATALOG_MART, publish_snapshot
from src.serve.app import create_app
from src.silver.cpe_dictionary import write_cpe_dictionary
from src.silver.cwe_catalog import write_cwe_catalog
from src.silver.epss import write_epss
from src.silver.kev import write_kev
from src.silver.legacy_union import transform_legacy_records
from src.silver.writer import write_silver

from tests.test_load_warehouse import _CVE, _CPE, _CVSS, _CPE_DICT

# KEV + EPSS populated so the manifest's high-water marks are real dates, not NULL.
_KEV = [{
    "cve_id": "CVE-2024-0001", "vendor_project": "Apache", "product": "Syncope",
    "vulnerability_name": "Apache Syncope RCE", "date_added": "2024-02-10",
    "short_description": "RCE.", "required_action": "Patch.",
    "due_date": "2020-01-01", "known_ransomware_use": True,
}]
_EPSS = [{"cve_id": "CVE-2024-0001", "epss_score": 0.97531,
          "epss_percentile": 0.99012, "score_date": "2024-03-15"}]

_UTC = timezone.utc


@pytest.fixture
def warehouse(tmp_path):
    """A real on-disk warehouse built from tiny silver fixtures (KEV + EPSS populated)."""
    silver = tmp_path / "silver"
    write_silver(transform_legacy_records(_CVE, _CPE, _CVSS), silver_root=str(silver))
    write_cpe_dictionary(_CPE_DICT, silver_root=str(silver))
    write_kev(_KEV, silver_root=str(silver))
    write_epss(_EPSS, silver_root=str(silver))
    write_cwe_catalog([], silver_root=str(silver))
    db = tmp_path / "warehouse.duckdb"
    run_from_silver(silver_dir=str(silver), db_path=str(db))
    return str(db)


@pytest.fixture
def serve_root(tmp_path):
    return str(tmp_path / "serve")


@pytest.fixture
def published(warehouse, serve_root):
    """Publish one snapshot and hand back its summary + a live client over the serve root."""
    summary = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    with TestClient(create_app(serve_root)) as client:
        yield summary, client


# --- downloads index ------------------------------------------------------------------

def test_downloads_index_lists_bundle_files_with_counts_and_freshness(published):
    summary, client = published
    body = client.get("/downloads").json()

    assert body["snapshot_id"] == summary["snapshot_id"]
    assert body["build_timestamp"]
    # Freshness marks come through verbatim from the manifest's high-water marks.
    assert body["freshness"] == {
        "max_published_date": "2024-03-01",
        "epss_score_date": "2024-03-15",
        "kev_catalog_date": "2024-02-10",
    }

    # Every published mart appears as both a Parquet and a CSV entry, each carrying its row
    # count and a versioned download URL naming this snapshot. The index is the manifest —
    # nothing published is withheld from it (issue 175).
    manifest_bundle = summary["manifest"]["datasets"]
    by_key = {(d["name"], d["format"]): d for d in body["datasets"]}
    assert set(by_key) == {(d["name"], d["format"]) for d in manifest_bundle}
    for d in manifest_bundle:
        entry = by_key[(d["name"], d["format"])]
        assert entry["row_count"] == d["row_count"]
        assert entry["path"] == d["path"]
        assert entry["url"] == f"/bundle/{summary['snapshot_id']}/{d['path']}"

    # Both formats are advertised for at least one real mart.
    assert {"parquet", "csv"} <= {d["format"] for d in body["datasets"]}


def test_downloads_index_offers_the_catalog_mart(published):
    """The catalog is discoverable in the index, not just fetchable if you guess its URL.

    /downloads is how a bulk caller finds a mart at all — the console's Methodology tab and
    any scripted retrieval read this list. A file reachable only by hand-built URL would be
    reachable in the same sense the carve-out left it (issue 175).
    """
    _, client = published
    entries = [d for d in client.get("/downloads").json()["datasets"]
               if d["name"] == CATALOG_MART]
    assert {d["format"] for d in entries} == {"parquet", "csv"}
    assert all(d["row_count"] > 0 and d["url"] for d in entries)


def test_downloads_index_503_before_first_publish(serve_root):
    with TestClient(create_app(serve_root)) as client:
        r = client.get("/downloads")
    assert r.status_code == 503
    assert r.json()["status"] == "no_snapshot"


# --- versioned bundle files: serving, CORS, immutable caching -------------------------

def _first(datasets, fmt):
    """A downloads-index entry of the given format (row-bearing marts sort first)."""
    entries = [d for d in datasets if d["format"] == fmt]
    entries.sort(key=lambda d: d["row_count"], reverse=True)
    return entries[0]


def test_bundle_file_served_with_cors_and_immutable_cache_headers(published):
    _, client = published
    entry = _first(client.get("/downloads").json()["datasets"], "parquet")

    r = client.get(entry["url"])
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == "*"
    cc = r.headers["cache-control"]
    assert "immutable" in cc and "public" in cc and "max-age=31536000" in cc
    assert r.headers["accept-ranges"] == "bytes"
    assert r.content  # non-empty Parquet bytes


def test_bundle_file_answers_head_with_length_and_no_body(published):
    """duckdb-wasm probes each parquet with a HEAD before reading it; the route must answer
    200 with a Content-Length and empty body, not the 405 a bare @router.get returned."""
    _, client = published
    entry = _first(client.get("/downloads").json()["datasets"], "parquet")

    head = client.head(entry["url"])
    assert head.status_code == 200
    assert head.content == b""  # HEAD carries headers only, no body
    # The length probe is the whole point: it must equal the real file size.
    assert int(head.headers["content-length"]) == int(
        client.get(entry["url"]).headers["content-length"])
    assert head.headers["access-control-allow-origin"] == "*"


def test_versioned_url_etag_is_snapshot_id_not_the_stable_no_cache_header(published):
    summary, client = published
    entry = _first(client.get("/downloads").json()["datasets"], "csv")
    r = client.get(entry["url"])
    # The versioned URL owns its headers: snapshot-id ETag + immutable cache, and it is NOT
    # re-stamped with the API's stable-URL `no-cache`.
    assert r.headers["etag"] == f'"{summary["snapshot_id"]}"'
    assert "no-cache" not in r.headers["cache-control"]
    assert r.headers["content-type"].startswith("text/csv")


def test_catalog_file_is_served_from_the_static_bundle(published):
    """The per-CVE catalog resolves at its versioned URL like every other mart (issue 175).

    It was carved out of the Layer-3 contract as "too large for a browser" — but issues
    151/152 took DuckDB-WASM out of the console entirely, so no page loads a bundle file in
    a browser any more, and the carve-out only made 261 MB per snapshot unreachable. It is
    the richest mart and the one `/cves` pages, so bulk callers belong on the Parquet.
    """
    summary, client = published
    r = client.get(f"/bundle/{summary['snapshot_id']}/marts/{CATALOG_MART}.parquet")
    assert r.status_code == 200
    assert r.content[:4] == b"PAR1"  # real Parquet bytes, not an error body
    # It inherits the same immutable contract as the rest of the bundle, not a special case.
    assert r.headers["etag"] == f'"{summary["snapshot_id"]}"'
    assert r.headers["access-control-allow-origin"] == "*"
    assert "immutable" in r.headers["cache-control"]


def test_unknown_snapshot_file_and_traversal_are_404(published):
    summary, client = published
    sid = summary["snapshot_id"]
    assert client.get(f"/bundle/{sid}/marts/does_not_exist.parquet").status_code == 404
    assert client.get("/bundle/nope-snapshot/marts/weakness_mart.parquet").status_code == 404
    # A traversal attempt matches no listed dataset path, so it is a plain 404.
    assert client.get(f"/bundle/{sid}/marts/..%2Fmanifest.json").status_code == 404


def test_bundle_cors_preflight_is_allowed(published):
    summary, client = published
    entry = _first(client.get("/downloads").json()["datasets"], "parquet")
    r = client.options(entry["url"])
    assert r.status_code == 204
    assert r.headers["access-control-allow-origin"] == "*"
    assert "GET" in r.headers["access-control-allow-methods"]
    assert "Range" in r.headers["access-control-allow-headers"]


# --- DuckDB-WASM-equivalent HTTP range-read smoke -------------------------------------

def test_range_read_smoke_over_served_parquet(published, tmp_path):
    """Stand in for DuckDB-WASM: a byte-range GET returns 206 partial content, and the fully
    fetched Parquet is a valid file DuckDB reads back at the manifest's row count."""
    _, client = published
    entry = _first(client.get("/downloads").json()["datasets"], "parquet")

    # A partial GET (what a DuckDB-WASM range read issues per row group) returns 206 with a
    # Content-Range and exactly the requested bytes.
    r = client.get(entry["url"], headers={"Range": "bytes=0-15"})
    assert r.status_code == 206
    assert r.headers["content-range"].startswith("bytes 0-15/")
    assert len(r.content) == 16
    assert r.content[:4] == b"PAR1"  # Parquet magic — the range read hit real file bytes

    # The whole served file is a valid Parquet DuckDB queries at the advertised row count.
    full = client.get(entry["url"])
    local = tmp_path / "fetched.parquet"
    local.write_bytes(full.content)
    con = duckdb.connect()
    try:
        (rows,) = con.execute(
            f"SELECT count(*) FROM read_parquet('{str(local).replace(os.sep, '/')}')"
        ).fetchone()
    finally:
        con.close()
    assert rows == entry["row_count"]


# --- versioned URLs are immutable across a hot-swap -----------------------------------

def test_versioned_url_still_serves_prior_snapshot_after_pointer_advances(
        warehouse, serve_root):
    a = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root,
                         now=datetime(2026, 7, 12, 12, 0, 0, tzinfo=_UTC), run_id="aaaa1111")
    with TestClient(create_app(serve_root)) as client:
        entry = _first(client.get("/downloads").json()["datasets"], "parquet")
        before = client.get(entry["url"])
        assert before.status_code == 200

        # Publish a second snapshot; `current` flips to b while the client stays up.
        b = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root,
                             now=datetime(2026, 7, 12, 13, 0, 0, tzinfo=_UTC),
                             run_id="bbbb2222")
        assert b["snapshot_id"] != a["snapshot_id"]
        assert client.get("/downloads").json()["snapshot_id"] == b["snapshot_id"]

        # a's versioned URL is content-addressed by a's id, so it still serves the same bytes.
        after = client.get(entry["url"])
        assert after.status_code == 200
        assert after.content == before.content
        assert after.headers["etag"] == f'"{a["snapshot_id"]}"'
