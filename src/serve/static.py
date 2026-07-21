"""Static assets validated by their content, not by the snapshot id (issue 162).

The read API's caching contract is "the snapshot id is the cache key" (issue 116): every
response carries ``ETag: "<snapshot_id>"`` under ``public, no-cache``, so a client
revalidates cheaply and sees new data the moment ``current`` advances. That is right for
the data routes, whose content genuinely changes with the snapshot.

It is wrong for the dashboards. They are plain files that carry no snapshot data — they
discover everything through ``/downloads`` at runtime (a test in ``test_serve_dashboards``
asserts they hardcode no snapshot ids) — so their bytes and the snapshot id are
uncorrelated, and validating one with the other fails in both directions:

* **a changed file is not re-fetched** — editing a stylesheet and reloading answered
  ``304`` off a validator that never looked at the file, so the old CSS was served until
  the next ``python -m src.publish``;
* **an unchanged file is re-fetched** — every publish rotated the validator for bytes that
  had not changed, re-downloading all of ``dashboards/vendor/`` (35 MB of
  ``duckdb-eh.wasm``) for nothing.

So these responses are exempted from the snapshot ETag in :mod:`.app` and validated here
instead, by a hash of the file's bytes.

Starlette's own default validator, ``md5(mtime + "-" + size)``, fixes only the first: a
deploy or a fresh ``git clone`` rewrites every mtime, so byte-identical files still look
new. Hashing the content instead keeps a vendored library's validator stable across
deploys, which is what makes the 35 MB worth vendoring in the first place.

``Cache-Control`` stays ``public, no-cache``. Dropping it would leave browsers caching
CSS/JS heuristically with no revalidation at all — a worse staleness bug than the one
being fixed — while ``no-cache`` means "store, but always revalidate", which a strong
content ETag makes a cheap ``304``.
"""

import hashlib
import os
import threading

from starlette.datastructures import Headers
from starlette.responses import FileResponse, Response
from starlette.staticfiles import NotModifiedResponse, StaticFiles
from starlette.types import Scope

# Read in chunks rather than whole: the vendored `duckdb-eh.wasm` is 35 MB and there is no
# reason to hold a copy of it in memory to hash it.
_CHUNK = 1024 * 1024

_CACHE_CONTROL = "public, no-cache"


class ContentHashedStaticFiles(StaticFiles):
    """``StaticFiles`` whose ``ETag`` is a hash of the file's bytes.

    Hashes are memoised per ``(path, mtime, size)``, so a file is read once per process
    per version of itself and every later request is a dict lookup. The first request for
    a large file pays the hash on the event loop (~100 ms for the 35 MB wasm); that is
    accepted rather than engineered around, because it happens once per process on a
    read-only API and the alternative — re-sending those 35 MB on every publish — costs
    far more.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Guarded because the ASGI server may serve concurrent requests for the same file
        # across threadpool workers; the hash itself is pure, so the lock only protects
        # the dict.
        self._etags: dict[str, tuple[float, int, str]] = {}
        self._lock = threading.Lock()

    def _etag(self, full_path: os.PathLike | str, stat_result: os.stat_result) -> str:
        key = str(full_path)
        stamp = (stat_result.st_mtime, stat_result.st_size)
        with self._lock:
            cached = self._etags.get(key)
        if cached is not None and cached[:2] == stamp:
            return cached[2]

        digest = hashlib.sha256()
        with open(full_path, "rb") as handle:
            while chunk := handle.read(_CHUNK):
                digest.update(chunk)
        # Truncated to 32 hex chars: this is a cache validator, not a security claim, and
        # a shorter header is cheaper on every conditional request. Strong (unquoted `W/`)
        # because range reads compare validators with `If-Range` and DuckDB-WASM fetches
        # the vendored wasm by range.
        etag = f'"{digest.hexdigest()[:32]}"'
        with self._lock:
            self._etags[key] = (*stamp, etag)
        return etag

    def file_response(
        self,
        full_path: os.PathLike | str,
        stat_result: os.stat_result,
        scope: Scope,
        status_code: int = 200,
    ) -> Response:
        # Starlette's own file_response builds the FileResponse and immediately evaluates
        # is_not_modified against it, so the content ETag has to replace the default
        # before that check rather than after — hence overriding the whole method.
        request_headers = Headers(scope=scope)
        response = FileResponse(full_path, status_code=status_code,
                                stat_result=stat_result)
        response.headers["etag"] = self._etag(full_path, stat_result)
        response.headers["cache-control"] = _CACHE_CONTROL
        if self.is_not_modified(response.headers, request_headers):
            return NotModifiedResponse(response.headers)
        return response
