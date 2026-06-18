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


def _english_title(titles):
    """Pick the English title from an NVD ``titles`` array, else the first, else None."""
    titles = titles or []
    for entry in titles:
        if entry.get("lang") == "en":
            return entry.get("title")
    return titles[0].get("title") if titles else None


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


def harvest_cpe_names(cpe_names):
    """Harvest dictionary entries for a list of CPE names.

    Returns a mapping ``cpe_name -> {"title", "deprecated"}``. Input is de-duplicated
    (first-seen order preserved) and falsy names are skipped; names absent from the
    dictionary are simply omitted from the result.

    A name whose lookup ultimately fails (retries exhausted) is logged and skipped
    rather than aborting the whole harvest — but if the failure *rate* over the last
    ``_FAILURE_WINDOW`` completions reaches ``_FAILURE_RATIO`` it raises
    :class:`HarvestAborted` to abort fast (the network is down, not flaky). The
    exception carries ``harvested`` — the entries gathered before the abort — so the
    caller can persist that partial progress; combined with batched persistence, a
    later run resumes.
    """
    names = list(dict.fromkeys(n for n in cpe_names if n))
    if not names:
        return {}

    out = {}
    recent = deque(maxlen=_FAILURE_WINDOW)  # True = failed lookup; sliding-window breaker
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
                    recent.append(True)
                    failures = sum(recent)
                    logger.warning(
                        "harvest: skipping %s after lookup failure (%d/%d recent): %s",
                        name, failures, len(recent), e,
                    )
                    if len(recent) >= _FAILURE_WINDOW and failures >= _FAILURE_RATIO * _FAILURE_WINDOW:
                        raise HarvestAborted(
                            f"aborting harvest: {failures}/{len(recent)} recent lookups "
                            f"failed (network/NVD down?)",
                            harvested=dict(out),
                        ) from e
                    continue
                recent.append(False)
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
