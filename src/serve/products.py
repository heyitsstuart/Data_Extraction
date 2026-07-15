"""Product lookup + suggestions endpoints over the product marts (issues 127, 138).

The site's single most common question — *"is my version of product X affected?"* — as
one cacheable HTTP call. ``GET /products/lookup?vendor=&product=&version=`` reads the
mart (one row per affected ``(vendor, product, cve_id, version window)``) and, when a
version is supplied, keeps only the rows whose window *covers* it.
``GET /products/suggest?q=`` (issue 138) is the discoverability companion: a ranked
autocomplete over ``product_index_mart`` so users find canonical names instead of
guessing them.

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

# Name-matching fold (issue 138): silver stores the display form of CPE names (underscores
# rewritten to spaces — "http server"), but real CPE tokens write "http_server". Both
# endpoints fold case and '_'<->' ' on BOTH sides of every comparison, so either form
# matches; deliberately nothing more (no hyphen/punctuation folding, no fuzziness) — a
# similarly-named but different product must still miss.
# A SQL-fragment template applied to trusted column names only; user values are always
# bound parameters, pre-folded by :func:`_fold` (the same rule, Python side).
_FOLDED_SQL = "replace(lower({}), '_', ' ')"


def _fold(name):
    """The Python side of the SQL fold above, applied to user-supplied name text."""
    return name.lower().replace("_", " ")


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

    # The mart is product-scoped by construction, so a folded equality on (vendor,
    # product) is the whole SQL filter; the version test happens in Python below because
    # it must be numeric-aware, which SQL string order is not. Ordered here so the
    # response order is deterministic regardless of scan order.
    rows = query(
        snapshot,
        f"SELECT * FROM product_lookup_mart "
        f"WHERE {_FOLDED_SQL.format('vendor')} = ? AND {_FOLDED_SQL.format('product')} = ? "
        f"ORDER BY cve_id, version_start_including NULLS FIRST, "
        f"version_end_excluding NULLS FIRST, version",
        [_fold(vendor), _fold(product)],
    )

    if version is not None:
        version_key = _version_key(version)
        rows = [r for r in rows if _covers(r, version, version_key)]

    return {"vendor": vendor, "product": product, "version": version, "items": rows}


def _like_literal(text):
    """Escape LIKE wildcards so user text matches literally (with ``ESCAPE '\\'``).

    ``_`` needs no escaping here: the fold has already rewritten it to a space before
    this runs, so only ``%`` (and the escape character itself) can act as a wildcard.
    """
    return text.replace("\\", "\\\\").replace("%", "\\%")


@router.get("/products/suggest")
def product_suggest(
    request: Request,
    q: str = Query(..., min_length=1,
                   description="Name text to complete; matched case-insensitively and "
                               "underscore-folded as a substring of vendor or product."),
    limit: int = Query(10, ge=1, le=50,
                       description="Maximum suggestions returned (default 10, max 50)."),
):
    """Ranked product-name suggestions off ``product_index_mart`` (issue 138).

    Returns ``{"q", "items": [...]}`` where each item is an index row — vendor, product,
    ``cve_count``, ``kev_cve_count`` — for every product whose folded vendor or product
    name contains the folded ``q``, ordered by ``cve_count`` descending (the product the
    user probably means first) then name. The index mart holds one small row per distinct
    (vendor, product), so keystroke-cadence traffic never scans the big lookup mart. No
    match is an empty list, never an error.
    """
    snapshot = request.state.snapshot
    if snapshot is None:
        return no_snapshot()

    pattern = f"%{_like_literal(_fold(q))}%"
    rows = query(
        snapshot,
        f"SELECT vendor, product, cve_count, kev_cve_count FROM product_index_mart "
        f"WHERE {_FOLDED_SQL.format('vendor')} LIKE ? ESCAPE '\\' "
        f"OR {_FOLDED_SQL.format('product')} LIKE ? ESCAPE '\\' "
        f"ORDER BY cve_count DESC, vendor, product LIMIT ?",
        [pattern, pattern, limit],
    )
    return {"q": q, "items": rows}
