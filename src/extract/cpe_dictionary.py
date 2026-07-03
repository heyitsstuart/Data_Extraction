"""NVD CPE dictionary client.

Harvests human-readable titles and deprecation status for CPE names from the NVD
CPE API (``/rest/json/cpes/2.0``). This is the only *new* rate-limited API
dependency; it reuses ``_request_with_retry`` (the same exponential-backoff +
Retry-After logic the CVE feed uses) and the optional ``NVD_API_KEY`` — the same
key works across every NVD REST service, so no separate credential is needed.

The harvest is *referenced-only*: callers pass the CPE names already referenced by
stored CVEs, never the full ~1.3M-entry dictionary. Persistence and the warehouse
join live elsewhere (``src/store/cpe_dictionary_store.py`` / ``schema.sql``); this
module is pure HTTP + parsing so it can be unit-tested with mocked requests.
"""

import os
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta

import dotenv

from .cve_api import _request_with_retry
from ..logging_config import get_logger

dotenv.load_dotenv()

logger = get_logger(__name__)


class HarvestAborted(RuntimeError):
    """Raised when the failure-rate breaker trips mid-harvest.

    Subclasses ``RuntimeError`` for backward compatibility (callers that catch
    ``RuntimeError`` still work). Carries ``harvested`` — the ``name -> {title,
    deprecated}`` entries gathered *before* the abort — so the caller can still
    persist them instead of discarding the partial progress.
    """

    def __init__(self, message, harvested):
        super().__init__(message)
        self.harvested = harvested


# A single name that exhausts its retry budget is skipped, not fatal — one
# transient blip shouldn't discard a multi-hour harvest. But when the network/NVD is
# *down* (not merely flaky) we want to bail fast so the (resumable) harvest is retried
# later instead of grinding through thousands of doomed, fully-backed-off lookups.
# A strict *consecutive*-failure count is fooled by the occasional success that slips
# through a 503 storm (it resets the count), so we track the failure *rate* over a
# sliding window of recent completions instead: once at least _FAILURE_WINDOW lookups
# have completed and the failure rate over that window reaches _FAILURE_RATIO, abort.
# Scattered failures (a missing name, one transient blip) stay well under the ratio.
_FAILURE_WINDOW = int(os.getenv("NVD_HARVEST_FAILURE_WINDOW", "25"))
_FAILURE_RATIO = float(os.getenv("NVD_HARVEST_FAILURE_RATIO", "0.8"))

# Per-name lookups run on a small thread pool so NVD's network round-trip (~1s+)
# overlaps across names. This does NOT exceed the rate limit: the shared throttle
# in cve_api governs the aggregate request rate regardless of worker count — the
# pool only hides latency so throughput reaches the cap (~1.5 req/s) instead of
# stalling at one-request-at-a-time (~0.5 req/s). Tune with NVD_HARVEST_WORKERS.
_HARVEST_WORKERS = int(os.getenv("NVD_HARVEST_WORKERS", "6"))

CPE_API_URL = os.getenv(
    "NVD_CPE_API_URL", "https://services.nvd.nist.gov/rest/json/cpes/2.0"
)
API_KEY = os.getenv("NVD_API_KEY", "")

# Page size for the *bulk* dictionary download (the API maximum). The whole ~1.4M-entry
# dictionary is ~140 pages at this size — minutes of request budget versus the weeks a
# one-request-per-name harvest needs.
FULL_PAGE_SIZE = int(os.getenv("NVD_CPE_PAGE_SIZE", "10000"))


class HarvestBreaker:
    """Sliding-window failure-rate circuit breaker for the CPE harvest.

    Records the outcome (failed / ok) of recent lookups; trips once at least ``window``
    lookups have completed *and* the failure rate over that window reaches ``ratio`` —
    NVD is down, not merely flaky. A single name's transient failure stays well under the
    ratio and is tolerated (it's retried up to ``NVD_MAX_ATTEMPTS`` per request first).

    Passing **one** instance across successive :func:`harvest_cpe_names` batches makes the
    breaker span a whole multi-batch run, so a persistent outage stops the run no matter
    how small the per-batch chunk is. (A breaker rebuilt per batch with a chunk smaller
    than ``window`` could never accumulate enough samples to trip — it would grind through
    every remaining name "for nothing".)
    """

    def __init__(self, window=_FAILURE_WINDOW, ratio=_FAILURE_RATIO):
        self.window = window
        self.ratio = ratio
        self.recent = deque(maxlen=window)

    def record(self, failed):
        self.recent.append(bool(failed))

    @property
    def failures(self):
        return sum(self.recent)

    def tripped(self):
        return len(self.recent) >= self.window and self.failures >= self.ratio * self.window


def _english_title(titles):
    """Pick the English title from an NVD ``titles`` array, else the first, else None."""
    titles = titles or []
    for entry in titles:
        if entry.get("lang") == "en":
            return entry.get("title")
    return titles[0].get("title") if titles else None


def _parse_products(data):
    """Reduce an NVD CPE API response to ``{cpe_name, title, deprecated}`` entries."""
    entries = []
    for product in data.get("products", []) or []:
        cpe = product.get("cpe", {}) or {}
        name = cpe.get("cpeName")
        if not name:
            continue
        entries.append({
            "cpe_name": name,
            "title": _english_title(cpe.get("titles")),
            "deprecated": bool(cpe.get("deprecated", False)),
        })
    return entries


def iter_full_dictionary_pages(start_index=0, page_size=FULL_PAGE_SIZE):
    """Yield ``(entries, next_index, total)`` pages of the **entire** NVD CPE dictionary.

    Unlike the per-name harvest this walks ``/cpes/2.0`` with *no* filter, so the whole
    ~1.4M-entry dictionary arrives in ~140 max-size pages — a bulk job measured in
    minutes of request budget, not weeks. Each page's products are reduced to the three
    fields the silver dictionary needs (``cpe_name``, ``title``, ``deprecated``); entries
    without a ``cpeName`` are dropped. ``start_index`` lets a caller resume from a
    persisted cursor (the caller is responsible for durably landing each yielded page
    before advancing). Reuses ``_request_with_retry`` — pacing, backoff, and Retry-After
    are identical to every other NVD call.
    """
    params = {"resultsPerPage": page_size, "startIndex": start_index}
    headers = {"apiKey": API_KEY} if API_KEY else None
    logger.info("bulk dictionary: fetching CPE pages from index %d (%d/page)",
                start_index, page_size)
    while True:
        data = _request_with_retry(CPE_API_URL, dict(params), headers=headers)
        total = data.get("totalResults", 0)
        entries = _parse_products(data)
        next_index = params["startIndex"] + page_size
        logger.info("bulk dictionary: page @%d — %d entr(y/ies), %d/%d",
                    params["startIndex"], len(entries), min(next_index, total), total)
        yield entries, next_index, total
        if next_index >= total:
            break
        params["startIndex"] = next_index


# NVD caps lastModStartDate..lastModEndDate ranges at 120 consecutive days; longer
# refresh windows are walked in chunks under that cap.
MAX_MOD_WINDOW = timedelta(days=115)


def iter_modified_dictionary_pages(start, end, page_size=FULL_PAGE_SIZE):
    """Yield ``(entries, next_index, total)`` pages of dictionary entries modified in ``[start, end]``.

    The incremental complement to :func:`iter_full_dictionary_pages`: only entries NVD
    modified (created, retitled, deprecated) inside the window are returned, so keeping
    a local mirror fresh costs a few pages instead of a full re-download. Windows longer
    than NVD's 120-day cap are transparently walked in :data:`MAX_MOD_WINDOW` chunks;
    ``next_index``/``total`` are per-chunk (callers typically just consume ``entries``).
    """
    headers = {"apiKey": API_KEY} if API_KEY else None
    cursor = start
    while cursor < end:
        chunk_end = min(cursor + MAX_MOD_WINDOW, end)
        params = {
            "resultsPerPage": page_size,
            "startIndex": 0,
            "lastModStartDate": cursor.isoformat(),
            "lastModEndDate": chunk_end.isoformat(),
        }
        logger.info("dictionary refresh: fetching entries modified %s..%s",
                    cursor.isoformat(), chunk_end.isoformat())
        while True:
            data = _request_with_retry(CPE_API_URL, dict(params), headers=headers)
            total = data.get("totalResults", 0)
            entries = _parse_products(data)
            next_index = params["startIndex"] + page_size
            logger.info("dictionary refresh: page @%d — %d entr(y/ies), %d/%d",
                        params["startIndex"], len(entries), min(next_index, total), total)
            yield entries, next_index, total
            if next_index >= total:
                break
            params["startIndex"] = next_index
        cursor = chunk_end


def fetch_cpe_dictionary_entry(cpe_name):
    """Look up one CPE name in the NVD CPE dictionary.

    Returns ``{"title", "deprecated"}`` for the matched product, or ``None`` when
    the name is not in the dictionary (no ``products`` in the response). ``title``
    is ``None`` when the entry carries no title at all.

    Queries via ``cpeMatchString`` rather than ``cpeName``: the names we harvest are
    the CPE *match criteria* referenced by CVEs, which are routinely wildcarded
    (e.g. ``cpe:2.3:a:lfprojects:mlflow:*:*:*:*:*:*:*:*``). The ``cpeName`` parameter
    only accepts a fully-specified name and returns 404 for any wildcard, whereas
    ``cpeMatchString`` resolves the criteria to its matching dictionary entries. The
    first match is used as the representative title/deprecation for the criteria.
    """
    data = _request_with_retry(
        CPE_API_URL,
        {"cpeMatchString": cpe_name},
        headers={"apiKey": API_KEY} if API_KEY else None,
    )
    products = data.get("products", []) or []
    if not products:
        return None
    cpe = products[0].get("cpe", {})
    return {
        "title": _english_title(cpe.get("titles")),
        "deprecated": bool(cpe.get("deprecated", False)),
    }


def harvest_cpe_names(cpe_names, *, breaker=None):
    """Harvest dictionary entries for a list of CPE names.

    Returns a mapping ``cpe_name -> {"title", "deprecated"}``. Input is de-duplicated
    (first-seen order preserved) and falsy names are skipped; names absent from the
    dictionary are simply omitted from the result. Each lookup is retried up to
    ``NVD_MAX_ATTEMPTS`` (default 8) by :func:`_request_with_retry`, so a misfiring
    server is ridden through before a name is counted as failed.

    A name whose lookup ultimately fails (retries exhausted) is logged and skipped
    rather than aborting the whole harvest — but if the failure *rate* over the breaker's
    sliding window reaches its ratio it raises :class:`HarvestAborted` to abort fast (the
    network is down, not flaky). The exception carries ``harvested`` — the entries gathered
    before the abort — so the caller can persist that partial progress.

    Pass a shared :class:`HarvestBreaker` via ``breaker`` to make the breaker span several
    successive batches (so a persistent outage stops a chunked run regardless of batch
    size); omit it and a fresh per-call breaker is used (legacy behaviour).
    """
    names = list(dict.fromkeys(n for n in cpe_names if n))
    if not names:
        return {}

    breaker = breaker if breaker is not None else HarvestBreaker()
    out = {}
    processed = 0
    with ThreadPoolExecutor(max_workers=_HARVEST_WORKERS) as pool:
        futures = {pool.submit(fetch_cpe_dictionary_entry, n): n for n in names}
        try:
            for future in as_completed(futures):
                name = futures[future]
                processed += 1
                try:
                    entry = future.result()
                except Exception as e:  # noqa: BLE001 - one bad name must not kill the harvest
                    breaker.record(True)
                    logger.warning(
                        "harvest: skipping %s after lookup failure (%d/%d recent): %s",
                        name, breaker.failures, len(breaker.recent), e,
                    )
                    if breaker.tripped():
                        raise HarvestAborted(
                            f"aborting harvest: {breaker.failures}/{len(breaker.recent)} "
                            f"recent lookups failed (network/NVD down?)",
                            harvested=dict(out),
                        ) from e
                    continue
                breaker.record(False)
                if entry is not None:
                    out[name] = entry
                if processed % 100 == 0:
                    logger.info(
                        "harvest: looked up %d/%d names (%d titles)",
                        processed, len(names), len(out),
                    )
        finally:
            # On an early abort, don't wait on the remaining in-flight lookups.
            pool.shutdown(cancel_futures=True)
    return out
