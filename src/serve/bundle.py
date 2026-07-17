"""Downloads index + Layer-3 static bundle hosting (issue 128).

Layers 2 and 3 of the serving stack, both reading the same published snapshot the API
already serves. Two surfaces:

* ``GET /downloads`` — the **downloads index** (Layer 2). Derived entirely from the current
  snapshot's manifest, it lists every bundle-eligible published mart file (Parquet + CSV)
  with its row count, format, and a *versioned* download URL, plus the snapshot's freshness
  marks. Researchers script bulk retrieval off this instead of paging the API; dashboards
  discover datasets here rather than hardcoding paths — the manifest is the contract.
* ``GET /bundle/{snapshot_id}/marts/{filename}`` — the **static bundle files** (Layer 3).
  Serves a snapshot's mart Parquet/CSV straight off disk under a URL that names the snapshot
  id, with CORS headers and far-future ``immutable`` caching. Because the snapshot id is in
  the path, the content at a versioned URL never changes — it is immutable *by construction*
  — so a browser's DuckDB-WASM engine can issue HTTP **range reads** (only the row groups a
  query needs transfer) against static hosting with no backend on the chart path.

The per-CVE **catalog mart is excluded** from both surfaces: it is one row per CVE — too
large to ship to a browser — so it stays API-only (:mod:`.catalog`). Serving is manifest
driven: the bundle route only serves files the current snapshot's manifest lists (minus the
catalog), which both enforces the contract and closes off path traversal — an unlisted path
is simply a 404. Versioned URLs are served independently of the API's hot-swapped handle, so
a still-retained older snapshot's files keep resolving after ``current`` advances.
"""

import json
import os

from fastapi import APIRouter, Request, Response
from fastapi.responses import FileResponse, JSONResponse

from ..publish.snapshot import CATALOG_MART, read_manifest, snapshot_dir
from .common import no_snapshot

router = APIRouter()

# URL prefix for the versioned static bundle files. The app skeleton imports this to exempt
# these URLs from its stable-URL ETag/`no-cache` middleware: their content is immutable and
# keyed by the snapshot id in the path, so they carry their own far-future cache headers and
# must not be re-stamped with the *current* snapshot's ETag (they may serve an older one).
BUNDLE_URL_PREFIX = "/bundle"

# The subdirectory (inside each snapshot) the publish step writes mart exports under, and the
# extensions it emits — the on-disk layout the manifest's dataset `path`s already encode
# (`marts/<mart>.<ext>`). Named here only to build the served file path and its media type.
_MARTS_SUBDIR = "marts"
_MEDIA_TYPES = {".parquet": "application/vnd.apache.parquet", ".csv": "text/csv"}

# Far-future immutable caching for the versioned bundle files: the URL is content-addressed
# by the snapshot id, so the bytes never change and a cache need never revalidate (contrast
# the API's stable-URL `public, no-cache`). One year is the max age HTTP caches honour.
_IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable"

# CORS for the bundle files so a dashboard page on another origin can fetch them from the
# browser. Everything served is public data, so any origin is allowed. DuckDB-WASM range
# reads need the response's range/length headers readable cross-origin, and `Range` must be
# an accepted request header for the (occasionally preflighted) partial GET.
_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "Access-Control-Allow-Headers": "Range, If-None-Match",
    "Access-Control-Expose-Headers": (
        "Accept-Ranges, Content-Range, Content-Length, ETag, Cache-Control"),
}


def _bundle_datasets(manifest):
    """The manifest's datasets that belong in the static bundle: everything but the catalog.

    The catalog mart is API-only (too large for a browser), so it is carved out of the
    Layer-3 contract here. Every other published mart file (both formats) rides along.
    """
    return [d for d in manifest["datasets"] if d["name"] != CATALOG_MART]


@router.get("/downloads")
def downloads_index(request: Request):
    """Downloads index for the current snapshot, derived from its manifest.

    Lists every bundle-eligible mart file with its format, row count, and a versioned
    ``/bundle/<snapshot_id>/<path>`` URL, alongside the snapshot id, build timestamp, and
    freshness marks so a researcher can script reproducible bulk retrieval and a dashboard
    can discover datasets by contract. ``503`` before the first snapshot is published,
    mirroring ``/health``.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()
    m = snapshot.manifest
    sid = m["snapshot_id"]
    datasets = [
        {
            "name": d["name"],
            "format": d["format"],
            "row_count": d["row_count"],
            "path": d["path"],
            "url": f"{BUNDLE_URL_PREFIX}/{sid}/{d['path']}",
        }
        for d in _bundle_datasets(m)
    ]
    # CORS like the bundle files: the downloads index is the dashboards' discovery
    # entrypoint, and a dashboard hosted on another origin (issue 138's host-agnostic
    # static directory) must be able to fetch it before it can reach the CORS-enabled
    # bundle URLs it lists. Same public-data rationale as _CORS_HEADERS.
    return JSONResponse({
        "snapshot_id": sid,
        "build_timestamp": m["build_timestamp"],
        "freshness": m["high_water_marks"],
        "datasets": datasets,
    }, headers={"Access-Control-Allow-Origin": "*"})


def _served_file(serve_root, snapshot_id, filename):
    """Resolve a requested bundle file to a real path, or ``None`` if it isn't served.

    Manifest-driven and safe by the same check: the file is served only if the snapshot's
    manifest lists ``marts/<filename>`` as a bundle-eligible dataset. That rejects the
    catalog mart, unknown datasets, and any traversal attempt (a crafted ``filename`` never
    matches a listed relative path) in one comparison — no separate path-sanitising needed.
    """
    try:
        manifest = read_manifest(serve_root, snapshot_id)
    except (FileNotFoundError, NotADirectoryError, json.JSONDecodeError):
        return None
    rel = f"{_MARTS_SUBDIR}/{filename}"
    if rel not in {ds["path"] for ds in _bundle_datasets(manifest)}:
        return None
    path = os.path.join(snapshot_dir(serve_root, snapshot_id), _MARTS_SUBDIR, filename)
    return path if os.path.isfile(path) else None


def _file_headers(snapshot_id):
    """CORS + immutable-cache + snapshot-id ETag headers for a served bundle file."""
    return {**_CORS_HEADERS, "Cache-Control": _IMMUTABLE_CACHE_CONTROL,
            "ETag": f'"{snapshot_id}"'}


@router.options(BUNDLE_URL_PREFIX + "/{snapshot_id}/marts/{filename}")
def bundle_file_preflight(snapshot_id: str, filename: str):
    """CORS preflight for the bundle files (a range GET can trigger one)."""
    return Response(status_code=204, headers=_CORS_HEADERS)


@router.api_route(BUNDLE_URL_PREFIX + "/{snapshot_id}/marts/{filename}",
                  methods=["GET", "HEAD"])
def bundle_file(request: Request, snapshot_id: str, filename: str):
    """Serve one snapshot's mart Parquet/CSV at its versioned, immutable URL.

    The snapshot id in the path makes the content immutable, so responses carry CORS and
    far-future ``immutable`` cache headers keyed by that id. Served straight off disk (not
    via the API's hot-swapped handle), so any still-retained snapshot's files resolve — and
    :class:`~starlette.responses.FileResponse` answers ``Range`` requests with a ``206`` for
    DuckDB-WASM range reads. Unknown, unlisted, or catalog files are ``404``.

    Registered for **HEAD** as well as GET: duckdb-wasm issues a HEAD length-probe before
    every parquet read, and FastAPI's ``APIRoute`` (unlike Starlette's plain ``Route``) does
    not auto-add HEAD, so a bare ``@router.get`` answered the probe with ``405`` and forced a
    fallback. ``FileResponse`` sends headers only (Content-Length from ``stat``, no body) for
    a HEAD request, which is exactly the length probe duckdb-wasm needs.
    """
    serve_root = request.app.state.serve_root
    path = _served_file(serve_root, snapshot_id, filename)
    if path is None:
        return JSONResponse({"detail": "Not found in the static bundle."}, status_code=404)
    media_type = _MEDIA_TYPES.get(os.path.splitext(filename)[1], "application/octet-stream")
    return FileResponse(path, media_type=media_type, headers=_file_headers(snapshot_id))
