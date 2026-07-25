"""Tests for the read-API skeleton — the HTTP test seam (issue 123).

Behaviour is asserted *exclusively* through the in-process FastAPI test client over a
published snapshot fixture (nothing touches app internals). This establishes the seam that
every later endpoint ticket builds on: build a tiny warehouse, publish it into a temp serve
root, point the app at that root, and drive it over HTTP. Covered here: the manifest/health
endpoint (snapshot id, build time, high-water marks), the ETag + long-lived cache headers
on every response, cheap revalidation (304), hot-swap when the pointer advances (no
restart), and serving from the snapshot alone — never the live warehouse. No network.

The validator names the snapshot **and** the serving code (``"<snapshot_id>-<build_id>"``,
issue 171): a body is a function of both, and validating on the snapshot alone made a
code-only deploy invisible to every warm client.
"""

import os
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from src.load.run_load import run_from_silver
from src.publish.snapshot import publish_snapshot
from src.serve.app import create_app
from src.serve.build_id import app_build_id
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


def test_health_reports_snapshot_identity_and_freshness(warehouse, serve_root):
    s = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    with TestClient(create_app(serve_root)) as client:
        r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["snapshot_id"] == s["snapshot_id"]
    assert body["build_timestamp"]
    assert body["high_water_marks"] == {
        "max_published_date": "2024-03-01",
        "epss_score_date": "2024-03-15",
        "kev_catalog_date": "2024-02-10",
    }


def test_every_response_carries_etag_and_revalidating_cache_headers(warehouse, serve_root):
    s = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    with TestClient(create_app(serve_root)) as client:
        r = client.get("/health")
    assert s["snapshot_id"] in r.headers["etag"]
    cc = r.headers["cache-control"]
    # Publicly cacheable but revalidated via the ETag (never `immutable`, so a new snapshot
    # is always seen) — the "cache aggressively, revalidate cheaply" contract.
    assert "public" in cc and "no-cache" in cc
    assert "immutable" not in cc


def test_hot_swap_serves_new_snapshot_and_etag_without_restart(warehouse, serve_root):
    a = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root,
                         now=datetime(2026, 7, 12, 12, 0, 0, tzinfo=_UTC), run_id="aaaa1111")
    with TestClient(create_app(serve_root)) as client:
        r1 = client.get("/health")
        assert r1.json()["snapshot_id"] == a["snapshot_id"]
        assert a["snapshot_id"] in r1.headers["etag"]

        # Publish a second snapshot into the same serve root; the pointer flips to b while
        # the SAME client stays up.
        b = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root,
                             now=datetime(2026, 7, 12, 13, 0, 0, tzinfo=_UTC), run_id="bbbb2222")
        assert b["snapshot_id"] != a["snapshot_id"]

        r2 = client.get("/health")  # no restart
        assert r2.json()["snapshot_id"] == b["snapshot_id"]
        assert b["snapshot_id"] in r2.headers["etag"]
        assert r2.headers["etag"] != r1.headers["etag"]


def test_conditional_get_revalidates_cheaply_with_304(warehouse, serve_root):
    publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    with TestClient(create_app(serve_root)) as client:
        etag = client.get("/health").headers["etag"]
        r = client.get("/health", headers={"If-None-Match": etag})
        assert r.status_code == 304
        assert r.content == b""
        assert r.headers["etag"] == etag
        assert "no-cache" in r.headers["cache-control"]
        # A mismatched validator (e.g. the snapshot advanced) gets a fresh 200.
        r2 = client.get("/health", headers={"If-None-Match": '"stale-id"'})
        assert r2.status_code == 200


def test_a_bare_snapshot_id_validator_no_longer_wins_a_304(warehouse, serve_root):
    """Issue 171's repro: the snapshot id alone is not the whole function of a body.

    A body is a function of the snapshot *and* the code that renders it, so a client that
    revalidates with the snapshot id alone — the validator this API used to issue, which a
    warm browser keeps sending across a code-only deploy — must be answered with the fresh
    body, not an empty ``304``.
    """
    s = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    with TestClient(create_app(serve_root)) as client:
        r = client.get("/health", headers={"If-None-Match": f'"{s["snapshot_id"]}"'})
    assert r.status_code == 200
    assert r.json()["snapshot_id"] == s["snapshot_id"]


def test_the_validator_names_both_the_snapshot_and_the_serving_code(warehouse, serve_root):
    """``ETag: "<snapshot_id>-<app_build_id>"`` — both inputs to the response body."""
    s = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    with TestClient(create_app(serve_root)) as client:
        etag = client.get("/health").headers["etag"]
    assert etag == f'"{s["snapshot_id"]}-{app_build_id()}"'
    # Still a strong quoted validator, and still cheap to revalidate against.
    assert etag.startswith('"') and not etag.startswith("W/")


def test_serves_from_snapshot_only_never_the_live_warehouse(warehouse, serve_root):
    s = publish_snapshot(warehouse_path=warehouse, serve_root=serve_root)
    # Delete the live warehouse entirely: the API must still serve, proving it reads only
    # the immutable snapshot bundle and never opens the live warehouse.
    os.remove(warehouse)
    with TestClient(create_app(serve_root)) as client:
        r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["snapshot_id"] == s["snapshot_id"]


def test_health_returns_503_when_nothing_published(serve_root):
    with TestClient(create_app(serve_root)) as client:
        r = client.get("/health")
    assert r.status_code == 503
    assert r.json()["status"] == "no_snapshot"
    assert "etag" not in r.headers
