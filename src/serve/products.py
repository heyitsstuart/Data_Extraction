"""Product-version lookup endpoint over ``product_lookup_mart`` (issue 127).

The site's single most common question — *"is my version of product X affected?"* — as
one cacheable HTTP call. ``GET /products/lookup?vendor=&product=&version=`` reads the
mart (one row per affected ``(vendor, product, cve_id, version window)``) and, when a
version is supplied, keeps only the rows whose window *covers* it.

Unlike the aggregate endpoints, which serve their mart verbatim, this one evaluates
version-window semantics **at query time** — because the mart deliberately carries the
four bounds raw (issue 118) so "affected?" is a question answered per request, not baked
in. The mart already narrows the candidates to a single product (a cheap parameterized
equality), so the covers-this-version test runs over a handful of rows, in Python, where
version comparison can be done *correctly*: SQL string order puts ``"1.10" < "1.9"``,
which is wrong for versions, so :func:`_version_key` compares segment-wise and
numeric-aware instead.

The window rules, for a supplied version ``V`` and a row:

* a row with **any** of the four range bounds set is a range — ``V`` is covered iff it
  satisfies every bound present: ``>= start_including``, ``> start_excluding``,
  ``<= end_including``, ``< end_excluding`` (the excluding bounds are the boundary values
  that are *not* covered);
* a row with **no** range bounds is a single CPE — ``version = 'ANY'`` (a ``*`` wildcard)
  affects the whole product and covers any ``V``; otherwise it is pinned and covers only
  the exact ``V`` it names.

With no version supplied, every affecting row for the product is returned. Rows are
served near-verbatim (all the mart's columns — window bounds, dictionary title, headline
severity/score, KEV/EPSS signals, patch flag), so NULL signals survive as JSON null and
the coverage-gap rows are never dropped. The query is parameterized over
``request.state.snapshot`` (the read-only handle the app skeleton resolves per request),
so this endpoint inherits the ETag/cache contract and the snapshots-only guarantee, and
returns the same 503 before the first publish.
"""

import re

from fastapi import APIRouter, Query, Request

from .common import no_snapshot, query

router = APIRouter()

# CPE's wildcard version token (a ``*`` in the CPE string, normalized upstream): the CPE
# names the product without pinning a version, so the whole product is affected.
_ANY_VERSION = "ANY"

# Split a version into maximal runs of digits / letters. "1.10a" -> ["1", "10", "a"].
_SEGMENT = re.compile(r"\d+|[A-Za-z]+")


def _version_key(version):
    """A sortable key for a version string: segment-wise and numeric-aware.

    Numeric segments compare by value (so ``9 < 10``, which lexicographic order gets
    wrong), a numeric segment sorts before a letter segment at the same position (so
    ``1.0 < 1.0a``), and a shorter prefix sorts before its extension (``1.2 < 1.2.1``).
    Each element is a ``(kind, number, text)`` triple so mixed segments stay comparable.
    """
    key = []
    for seg in _SEGMENT.findall(version):
        if seg.isdigit():
            key.append((0, int(seg), ""))
        else:
            key.append((1, 0, seg.lower()))
    return key


def _covers(row, version, version_key):
    """Does this mart row's affected-version window cover ``version``?

    ``version_key`` is ``_version_key(version)`` computed once by the caller. A row with
    any range bound is evaluated as a range; a row with none is a single CPE (wildcard =
    whole product, else pinned exact match).
    """
    si = row["version_start_including"]
    se = row["version_start_excluding"]
    ei = row["version_end_including"]
    ee = row["version_end_excluding"]

    if si is not None or se is not None or ei is not None or ee is not None:
        if si is not None and version_key < _version_key(si):
            return False
        if se is not None and version_key <= _version_key(se):
            return False
        if ei is not None and version_key > _version_key(ei):
            return False
        if ee is not None and version_key >= _version_key(ee):
            return False
        return True

    # No range bounds: a wildcard CPE affects every version; otherwise it is pinned to the
    # exact version token it carries.
    return row["version"] == _ANY_VERSION or row["version"] == version


@router.get("/products/lookup")
def product_lookup(
    request: Request,
    vendor: str = Query(..., description="CPE vendor, e.g. 'acme' (case-insensitive)."),
    product: str = Query(..., description="CPE product, e.g. 'alpha' (case-insensitive)."),
    version: str | None = Query(
        None, description="Installed version; when omitted, all affecting CVEs are returned."),
):
    """CVEs affecting ``vendor``/``product`` (optionally narrowed to those covering ``version``).

    Returns ``{"vendor", "product", "version", "items": [...]}`` where each item is a
    ``product_lookup_mart`` row — its version window, dictionary title, and folded
    severity / KEV / EPSS / patch signals — in ``cve_id`` order. An unknown product, or a
    version no window covers, yields an empty list, never an error.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()

    # An empty (or whitespace-only) version query param is "no version" — an unfilled input
    # box shouldn't silently exclude every non-wildcard row (its key would sort below all).
    # Normalized here so the filter below and the echoed value agree.
    if version is not None and not version.strip():
        version = None

    # The mart is product-scoped by construction, so a case-insensitive equality on
    # (vendor, product) is the whole SQL filter; the version test happens in Python below
    # because it must be numeric-aware, which SQL string order is not. Ordered here so the
    # response order is deterministic regardless of scan order.
    rows = query(
        snapshot,
        "SELECT * FROM product_lookup_mart "
        "WHERE lower(vendor) = lower(?) AND lower(product) = lower(?) "
        "ORDER BY cve_id, version_start_including NULLS FIRST, "
        "version_end_excluding NULLS FIRST, version",
        [vendor, product],
    )

    if version is not None:
        version_key = _version_key(version)
        rows = [r for r in rows if _covers(r, version, version_key)]

    return {"vendor": vendor, "product": product, "version": version, "items": rows}
