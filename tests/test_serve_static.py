"""Content-validated static assets (issue 162).

The dashboards are plain files served next to a data API whose whole caching contract is
"the snapshot id is the cache key" (issue 116). That contract does not fit them: a page
carries no snapshot data — it discovers everything through ``/downloads`` at runtime — so
its bytes and the snapshot id are uncorrelated. Validating them by the snapshot id got it
wrong in both directions: an edited stylesheet kept being answered ``304`` until the next
publish, and every publish re-downloaded 37 MB of unchanged vendored libraries.

So static assets are validated by their **content**. These tests pin that directly against
:class:`ContentHashedStaticFiles` over a temp directory, where a file can actually be
rewritten mid-test — the thing the HTTP-seam tests in ``test_serve_dashboards`` and
``test_serve_console`` cannot do to the repo's own dashboards directory.
"""

import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.serve.static import ContentHashedStaticFiles


@pytest.fixture
def assets(tmp_path):
    """A served directory whose files the test can rewrite."""
    (tmp_path / "app.css").write_text("body { color: red; }")
    (tmp_path / "big.bin").write_bytes(b"x" * (1024 * 1024))
    app = FastAPI()
    app.mount("/assets", ContentHashedStaticFiles(directory=str(tmp_path)), name="assets")
    with TestClient(app) as client:
        yield client, tmp_path


def _etag(client, name="app.css"):
    r = client.get(f"/assets/{name}")
    assert r.status_code == 200, name
    return r.headers["etag"]


def test_editing_a_file_changes_its_validator(assets):
    # The bug in one line: a stylesheet edited between requests must not keep answering
    # 304 off a validator that never looked at it.
    client, root = assets
    before = _etag(client)
    (root / "app.css").write_text("body { color: blue; }")
    assert _etag(client) != before


def test_rewriting_a_file_with_the_same_bytes_keeps_its_validator(assets):
    # The other half, and the reason mtime is not good enough: a deploy or a fresh clone
    # rewrites every mtime, and re-downloading 35 MB of byte-identical wasm for that is
    # exactly what the content hash exists to prevent.
    client, root = assets
    before = _etag(client, "big.bin")
    data = (root / "big.bin").read_bytes()
    (root / "big.bin").write_bytes(data)
    os.utime(root / "big.bin", (0, 0))
    assert _etag(client, "big.bin") == before


def test_an_unchanged_file_revalidates_to_304_with_no_body(assets):
    client, _ = assets
    etag = _etag(client)
    r = client.get("/assets/app.css", headers={"If-None-Match": etag})
    assert r.status_code == 304
    assert not r.content


def test_a_changed_file_answers_200_to_a_stale_validator(assets):
    client, root = assets
    stale = _etag(client)
    (root / "app.css").write_text("body { color: blue; }")
    r = client.get("/assets/app.css", headers={"If-None-Match": stale})
    assert r.status_code == 200
    assert "blue" in r.text


def test_assets_are_cacheable_but_always_revalidated(assets):
    # Without an explicit Cache-Control a browser is free to cache a stylesheet
    # heuristically and never revalidate — a worse staleness bug than the one being fixed.
    # `no-cache` means "store, but always revalidate", which the content ETag makes cheap.
    client, _ = assets
    cc = client.get("/assets/app.css").headers["cache-control"]
    assert "public" in cc and "no-cache" in cc
    assert "immutable" not in cc


def test_two_files_with_the_same_bytes_share_a_validator(assets):
    # A content hash is a statement about bytes, nothing else.
    client, root = assets
    (root / "copy.css").write_text((root / "app.css").read_text())
    assert _etag(client, "copy.css") == _etag(client, "app.css")


def test_the_validator_is_a_strong_quoted_etag(assets):
    # Quoted and not weak: range requests and `If-Range` compare strong validators, and
    # the vendored wasm is fetched by DuckDB-WASM with range reads.
    etag = _etag(client=assets[0])
    assert etag.startswith('"') and etag.endswith('"')
    assert not etag.startswith("W/")


def test_a_missing_file_is_still_a_404(assets):
    client, _ = assets
    assert client.get("/assets/nonesuch.css").status_code == 404
