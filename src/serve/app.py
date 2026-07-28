"""Read-only HTTP API over published serving snapshots (issue 123).

The API skeleton every later endpoint ticket builds on. It serves from the **immutable
snapshots** the publish step produces — never the live warehouse — so the gold rebuild and
serving never contend on DuckDB's single-writer file. A :class:`SnapshotHolder` reads the
atomic ``current`` pointer, opens that snapshot's serve warehouse **read-only**, and
**hot-swaps** to a newer snapshot when the pointer advances, with no restart.

Every **data** response carries ``ETag: "<snapshot_id>-<app_build_id>"`` under ``public,
no-cache``: a body is a function of the snapshot it was read from *and* the code that
rendered it, so the validator names both. Neither input changes often — the data at most
once per pipeline cycle, the code once per deploy — so a client or CDN that revalidates
gets a cheap ``304`` and otherwise serves from cache (issue 116's "snapshot id is the cache
key" contract, widened by issue 171 so a code-only deploy is not invisible to warm
clients; see :mod:`.build_id`). Endpoints only ever execute parameterized SQL against the
read-only handle — users can never submit SQL.

Two families of URL are exempt from that middleware because they validate themselves: the
versioned bundle URLs, which serve snapshot files straight off disk under their own
immutable cache headers, and the ``/dashboards`` static assets, whose bytes have nothing
to do with which snapshot is current and which are validated by a content hash instead
(issue 162, see :mod:`.static`).

The manifest/health endpoint lives here; the CVE list/detail/search endpoints (issues
124/125) are in :mod:`.catalog`, the aggregate/signal endpoints (issue 126) in
:mod:`.aggregates`, the product-version lookup (issue 127) in :mod:`.products`, and the
downloads index + versioned static bundle files (issue 128) in :mod:`.bundle` — all query
the same ``request.state.snapshot`` handle established here.

    python -m src.serve            # run the API with uvicorn
"""

import os
import threading
from contextlib import asynccontextmanager

import duckdb
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from ..config.config import SEARCH_ADMISSION_WAIT, SEARCH_CONCURRENCY, SERVE_DIR
from ..logging_config import get_logger
from ..publish.snapshot import read_current, read_manifest, snapshot_dir
from .admission import Admission
from .aggregates import router as aggregates_router
from .build_id import app_build_id
from .bundle import BUNDLE_URL_PREFIX, router as bundle_router
from .catalog import router as catalog_router
from .products import router as products_router
from .static import ContentHashedStaticFiles

logger = get_logger(__name__)

# Where the static dashboard pages are mounted. Named because the ETag middleware has to
# recognise the prefix to leave those responses alone (issue 162).
DASHBOARDS_URL_PREFIX = "/dashboards"

# Caching keyed by the snapshot id (issue 116): the ETag is the snapshot id and changes only
# when `current` advances. These endpoints live at STABLE urls whose content changes each
# publish, so — unlike the content-addressed, versioned bundle urls (Layer 3, a later
# ticket) — they must NOT be `immutable`/far-future, or a compliant cache would never re-fetch
# to see a new snapshot (defeating hot-swap + staleness detection). `no-cache` means "store,
# but always revalidate": paired with the ETag, revalidation is a cheap conditional GET that
# returns 304 while the snapshot is unchanged and 200 with fresh data the moment it advances.
_CACHE_CONTROL = "public, no-cache"


def _response_etag(snapshot_id):
    """The validator for a data response: the snapshot it was read from **and** the code.

    The snapshot id alone was almost right — a body is a function of the snapshot and the
    query — but it left out the second input, so a code-only deploy went invisible: every
    warm client kept revalidating against the old id and kept being handed an empty ``304``
    until the next publish (issue 171, see :mod:`.build_id`). Naming the build id too means
    a deploy rotates every validator exactly once, while an unchanged deployment serving an
    unchanged snapshot revalidates as cheaply as it ever did.
    """
    return f'"{snapshot_id}-{app_build_id()}"'


def _load_fts_extension(con):
    """Load DuckDB's FTS extension so the search endpoint can query the snapshot's index.

    The FTS *index* ships inside the serve warehouse (the publish step builds it), but the
    extension *binary* does not — a reader still needs it loaded to evaluate ``match_bm25``.
    Loading once here, when the snapshot handle is opened, means the search endpoint never
    loads at request time and child cursors inherit it (extensions are instance-global).
    Best-effort: on a host where the extension is unavailable this logs and continues so the
    non-search endpoints still serve; the search endpoint then degrades to a clear 503.
    """
    try:
        con.execute("INSTALL fts; LOAD fts;")
    except duckdb.Error as exc:
        logger.warning("serve: FTS extension unavailable, search disabled (%s)", exc)


class _ActiveSnapshot:
    """The snapshot the API is currently serving: its id, manifest, and read-only handle.

    Later endpoint tickets read ``connection`` (via ``request.state.snapshot``) to run
    parameterized queries against the serve warehouse; the skeleton only exposes the
    manifest.
    """

    def __init__(self, snapshot_id, manifest, connection):
        self.snapshot_id = snapshot_id
        self.manifest = manifest
        self.connection = connection


class SnapshotHolder:
    """Owns the currently-served snapshot and hot-swaps when ``current`` advances.

    Reads the atomic ``current`` pointer the publish step maintains; on the first request and
    whenever the pointer names a different snapshot, it opens the new snapshot's serve
    warehouse READ-ONLY and drops the previous handle. Only ever touches
    ``<serve_root>/snapshots/...`` — never the live warehouse.
    """

    def __init__(self, serve_root):
        self.serve_root = serve_root
        self._active = None
        self._lock = threading.Lock()

    def _load(self, snapshot_id):
        manifest = read_manifest(self.serve_root, snapshot_id)
        d = snapshot_dir(self.serve_root, snapshot_id)
        # The bundle names its own serve warehouse in the manifest — read it there rather
        # than re-hardcoding the filename the publish step chose.
        con = duckdb.connect(os.path.join(d, manifest["serve_warehouse"]), read_only=True)
        _load_fts_extension(con)
        logger.info("serve: opened snapshot %s (read-only)", snapshot_id)
        return _ActiveSnapshot(snapshot_id, manifest, con)

    def active(self):
        """The snapshot to serve now, hot-swapping if ``current`` advanced (or ``None``).

        ``None`` means nothing is published yet. The pointer read is a tiny file read done
        per request — the cheap staleness check that makes publishing invisible.
        """
        snapshot_id = read_current(self.serve_root)
        if snapshot_id is None:
            return None
        with self._lock:
            if self._active is None or self._active.snapshot_id != snapshot_id:
                # Open the new snapshot and drop the old handle (issue 116: "opens the new
                # serve warehouse and drops the old connection"). Endpoints resolve the
                # active snapshot once at the start of a request and use it only within that
                # request, so the dropped handle is not one an in-flight response depends on.
                previous, self._active = self._active, self._load(snapshot_id)
                if previous is not None:
                    previous.connection.close()
            return self._active

    def close(self):
        """Drop the open read-only handle (called on app shutdown)."""
        with self._lock:
            if self._active is not None:
                self._active.connection.close()
                self._active = None


def create_app(serve_root=SERVE_DIR, admission=None):
    """Build the read API serving from snapshots under ``serve_root``.

    Takes only ``serve_root`` — the app has no path to the live warehouse by construction,
    so it can only ever read published snapshots. ``admission`` bounds concurrent ``/search``
    work (issue 181) and is injectable so a test can drive the shed path deterministically
    instead of racing real requests.
    """
    holder = SnapshotHolder(serve_root)

    @asynccontextmanager
    async def lifespan(_app):
        yield
        holder.close()

    app = FastAPI(title="CVE warehouse read API", lifespan=lifespan)
    # The bundle route reads snapshot files straight off disk (never the hot-swapped handle),
    # so it needs the serving root; hang it on app state where the route can reach it.
    app.state.serve_root = serve_root
    # Search's concurrency bound lives on app state for the same reason: one per process,
    # reachable from the route, and replaceable in a test. Per-process is the right grain —
    # replicas are independent readers of an immutable snapshot (issue 174), so each one
    # protects its own CPU with nothing to coordinate.
    app.state.search_admission = admission if admission is not None else Admission(
        limit=SEARCH_CONCURRENCY, wait=SEARCH_ADMISSION_WAIT)

    @app.middleware("http")
    async def snapshot_cache_headers(request, call_next):
        # Resolve (and hot-swap to) the current snapshot once per request, stamp the ETag +
        # cache headers on every response whose content the snapshot actually determines,
        # and answer a matching conditional GET with a cheap 304 before doing any work.
        # Resolving touches the filesystem (pointer read, and a DuckDB open on swap), so it
        # runs in a threadpool to keep the event loop free.
        active = await run_in_threadpool(holder.active)
        request.state.snapshot = active
        # Two families of URL validate themselves and must be left alone — never
        # short-circuited to a 304 against the current snapshot id, never restamped with
        # its headers:
        #
        # * the versioned bundle URLs (Layer 3), content-addressed by the snapshot id in
        #   their path, carrying their own far-future `immutable` cache + snapshot-id
        #   ETag, which may name an OLDER snapshot than `current`. They do NOT need the
        #   build id issue 171 adds below: their body is a snapshot's mart file copied off
        #   disk byte for byte, never rendered by this code, so no change to serve code can
        #   alter what a versioned URL returns — the immutability is real, not assumed;
        # * the dashboards, which are plain files carrying no snapshot data at all (they
        #   discover everything through /downloads at runtime). Validating those by the
        #   snapshot id was wrong in both directions — an edited stylesheet answered 304
        #   until the next publish, and every publish re-sent 35 MB of unchanged vendored
        #   wasm — so they are validated by their content instead (issue 162, see
        #   .static.ContentHashedStaticFiles).
        path = request.url.path
        self_validating = (path.startswith(BUNDLE_URL_PREFIX + "/")
                           or path == DASHBOARDS_URL_PREFIX
                           or path.startswith(DASHBOARDS_URL_PREFIX + "/"))
        # `None` for a response this middleware must not validate — either a self-validating
        # URL or nothing published yet — so the two branches below agree by construction
        # about which responses get stamped and which get short-circuited.
        etag = None if (active is None or self_validating) \
            else _response_etag(active.snapshot_id)
        if etag is not None:
            if request.method in ("GET", "HEAD") and \
                    request.headers.get("if-none-match") == etag:
                return Response(status_code=304,
                               headers={"ETag": etag, "Cache-Control": _CACHE_CONTROL})
        response = await call_next(request)
        if etag is not None:
            response.headers["ETag"] = etag
            response.headers["Cache-Control"] = _CACHE_CONTROL
        return response

    @app.get("/health")
    def health(request: Request):
        """Manifest/health: snapshot id, build time, and data high-water marks.

        Lets the UI show "data as of ..." and detect staleness. ``503`` until the first
        snapshot is published.
        """
        active = request.state.snapshot
        if active is None:
            return JSONResponse({"status": "no_snapshot"}, status_code=503)
        m = active.manifest
        return {
            "status": "ok",
            "snapshot_id": m["snapshot_id"],
            "build_timestamp": m["build_timestamp"],
            "high_water_marks": m["high_water_marks"],
            "datasets": m["datasets"],
        }

    # CVE list & detail endpoints (issue 124), the aggregate/signal endpoints
    # (issue 126), and the product-version lookup (issue 127). They read the same
    # `request.state.snapshot` handle the middleware resolves, so they inherit the ETag,
    # caching, and snapshots-only guarantees established here.
    app.include_router(catalog_router)
    app.include_router(aggregates_router)
    app.include_router(products_router)
    # Layer 2 (downloads index) + Layer 3 (versioned static bundle files) — issue 128.
    app.include_router(bundle_router)
    # The static dashboard pages (issue 138): plain files that discover datasets through
    # /downloads at runtime and query the bundle's Parquet in-browser — the first real
    # consumer of the Layer-3 contract. Mounted here in every environment: issue 174 chose
    # a SINGLE ORIGIN — this process serves the JSON API and /dashboards together — and
    # explicitly rejected a split static host, which would have bought a free CDN for ~1 MB
    # of assets at the price of CORS on every JSON route and an `api-base` tag baked per
    # deploy, without removing the API server. Do not move this mount off-origin. They keep the
    # `no-cache` half of the API's contract but are validated by their **content**, not by
    # the snapshot id (issue 162) — their bytes have nothing to do with which snapshot is
    # current, and pretending otherwise both served stale assets and re-sent unchanged ones.
    app.mount(DASHBOARDS_URL_PREFIX,
              ContentHashedStaticFiles(
                  directory=os.path.join(os.path.dirname(__file__), "dashboards"),
                  html=True),
              name="dashboards")

    return app
