"""Resumable, fault-tolerant bronze sweep controller (issue 002).

Slice 001 gave us a transform-free landing primitive (:func:`land_raw_entries`).
This module hardens it into a sweep that survives a large, rate-limited, 503-prone
extraction: it splits the requested window into chunks no larger than NVD's 120-day
cap, pages each chunk with a *pinned* end bound, and advances a durable cursor **only
after** each batch of raw pages is safely on disk — so a crash mid-batch resumes at
the last persisted position and never skips or loses landed data.

Layered failure handling
------------------------
* **Transient** (429, 5xx, connection resets, timeouts): handled *inside* a single
  request by :func:`src.extract.cve_api._request_with_retry` — capped exponential
  backoff with jitter, honouring ``Retry-After``. Reused unchanged.
* **Page-level**: when a page exhausts that per-request budget it surfaces as a
  ``RuntimeError``. The sweep counts consecutive page failures and re-creates the
  iterator from the persisted cursor (re-landing an overlapping partial batch is
  idempotent — additive part files that silver later dedupes by natural key).
* **Persistent** (NVD is down, not just flaky): once consecutive page failures reach
  the breaker threshold, the sweep raises :class:`CircuitOpen` and stops cleanly with
  all progress preserved in the cursor, ready to resume later.

Window chunking, the breaker, and the campaign cursor live here; the legacy JSON-store
pipeline keeps its own ``fetch_state.json`` cursor untouched.
"""

import json
import os
import time
from datetime import datetime, timedelta, timezone

from ..config.config import BRONZE_DIR
from ..extract.cve_api import iter_published_pages, iter_modified_pages
from ..logging_config import get_logger
from .landing import land_raw_entries, _save_cursor

logger = get_logger(__name__)

# NVD caps a single query on the *time* window (120 days), not record count, so we
# never request a span wider than this. Pages within a chunk advance in batches; the
# breaker trips after this many consecutive page-fetch exhaustions.
CHUNK_DAYS = int(os.getenv("BRONZE_CHUNK_DAYS", "120"))
PAGE_BATCH = int(os.getenv("BRONZE_PAGE_BATCH", "5"))
BREAKER_THRESHOLD = int(os.getenv("BRONZE_BREAKER_THRESHOLD", "5"))

_ITER_FACTORIES = {
    "published": iter_published_pages,
    "modified": iter_modified_pages,
}


class CircuitOpen(Exception):
    """Raised when the sweep stops cleanly because NVD is persistently unavailable.

    All progress is preserved in the durable cursor; re-running :func:`run_sweep`
    resumes from exactly where it stopped.
    """


def _cursor_path(bronze_root, feed):
    return os.path.join(bronze_root, f"sweep_{feed}.cursor.json")


def _load_cursor(path):
    """Return the persisted sweep cursor, or ``None`` if there is none / it's torn."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _clear_cursor(path):
    """Remove the cursor once the whole window has been swept."""
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def _new_sweep_state(feed, start, end, chunk_days):
    """Build a fresh cursor positioned on the first chunk of ``[start, end]``."""
    chunk_end = min(start + timedelta(days=chunk_days), end)
    return {
        "feed": feed,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),  # pinned for the whole campaign
        "chunk_start": start.isoformat(),
        "chunk_end": chunk_end.isoformat(),  # pinned per chunk -> stable startIndex paging
        "page_index": 0,
    }


def _advance_chunk(state, chunk_days):
    """Roll the cursor to the next chunk, or return ``None`` when the window is done.

    The next chunk's bounds derive from the cursor's persisted ``chunk_end`` and
    ``window_end`` — never from a freshly-read clock — so the end bound stays pinned
    across resumes.
    """
    window_end = datetime.fromisoformat(state["window_end"])
    next_start = datetime.fromisoformat(state["chunk_end"])
    if next_start >= window_end:
        return None
    next_end = min(next_start + timedelta(days=chunk_days), window_end)
    state["chunk_start"] = next_start.isoformat()
    state["chunk_end"] = next_end.isoformat()
    state["page_index"] = 0
    return state


def _sweep_one_chunk(state, *, iter_factory, bronze_root, cursor_path,
                     page_batch, breaker_threshold, sleep, backoff_base, handle=None):
    """Page one chunk to bronze, landing in batches with breaker protection.

    The cursor's ``page_index`` advances only after a batch of ``page_batch`` pages
    (or the chunk's final page) is durably landed. On a page-fetch failure the
    iterator is re-created from the last persisted ``page_index``; the partial batch
    already landed is re-landed harmlessly on resume. When a ledger ``handle`` is
    given, each landed page bumps its pages/rows counters so the run row reflects how
    far the sweep got (including a run cut short by the breaker).
    """
    feed = state["feed"]
    chunk_start = datetime.fromisoformat(state["chunk_start"])
    chunk_end = datetime.fromisoformat(state["chunk_end"])
    failures = 0
    while True:
        pending = 0  # pages landed since the last cursor persist (reset per attempt)
        try:
            for raw_entries, next_index, total in iter_factory(
                chunk_start, chunk_end, state["page_index"]
            ):
                land_raw_entries(raw_entries, feed, bronze_root)
                if handle is not None:
                    landed = sum(1 for e in raw_entries if e)
                    handle.pages += 1
                    handle.rows_in += len(raw_entries)
                    handle.rows_written += landed
                failures = 0  # a page fetched + landed: NVD is responsive again
                pending += 1
                at_end = next_index >= total
                if pending >= page_batch or at_end:
                    state["page_index"] = next_index  # advance only after durable land
                    _save_cursor(cursor_path, state)
                    pending = 0
                if at_end:
                    return
            return  # iterator exhausted without an explicit end flag: chunk is done
        except RuntimeError as exc:
            # The page's own retry budget (429/5xx/resets) is already spent in
            # _request_with_retry; one exhaustion is one breaker tick.
            failures += 1
            logger.warning(
                "bronze sweep: %s page fetch failed (%d/%d consecutive) at index %d: %s",
                feed, failures, breaker_threshold, state["page_index"], exc,
            )
            if failures >= breaker_threshold:
                _save_cursor(cursor_path, state)  # preserve progress before bailing out
                raise CircuitOpen(
                    f"NVD persistently unavailable: {failures} consecutive {feed} page "
                    f"failures at index {state['page_index']}; progress preserved"
                ) from exc
            sleep(min(backoff_base * 2 ** (failures - 1), 60))
            # loop: re-create the iterator from the last persisted page_index


def _run_campaign(state, *, iter_factory, bronze_root, cursor_path, chunk_days,
                  page_batch, breaker_threshold, sleep, backoff_base, handle, feed):
    """Drive the chunked window to completion, chunk by chunk.

    Factored out of :func:`run_sweep` so the same loop runs with or without a ledger
    handle; the handle (when present) accumulates pages/rows across every chunk.
    """
    while state is not None:
        logger.info("bronze sweep %s chunk %s..%s", feed, state["chunk_start"], state["chunk_end"])
        _sweep_one_chunk(
            state,
            iter_factory=iter_factory,
            bronze_root=bronze_root,
            cursor_path=cursor_path,
            page_batch=page_batch,
            breaker_threshold=breaker_threshold,
            sleep=sleep,
            backoff_base=backoff_base,
            handle=handle,
        )
        state = _advance_chunk(state, chunk_days)
        if state is None:
            _clear_cursor(cursor_path)
        else:
            _save_cursor(cursor_path, state)


def run_sweep(feed, start, end=None, *, bronze_root=BRONZE_DIR, cursor_path=None,
              chunk_days=CHUNK_DAYS, page_batch=PAGE_BATCH,
              breaker_threshold=BREAKER_THRESHOLD, iter_factory=None,
              sleep=time.sleep, backoff_base=1.0, ledger=None):
    """Sweep one NVD feed's window into bronze, resumably and fault-tolerantly.

    Splits ``[start, end]`` into chunks of at most ``chunk_days`` (<=120) and lands
    each chunk's raw pages verbatim. A durable cursor (``bronze_root/sweep_<feed>.cursor.json``
    by default) is advanced only after each batch is on disk, so an interruption
    resumes from exactly where it stopped — a fresh call picks up the persisted cursor,
    keeping the pinned ``end`` bound rather than re-reading the clock. Raises
    :class:`CircuitOpen` if NVD is persistently down (progress preserved). Returns the
    final cursor state, or ``None`` once the whole window is swept.

    When a ``ledger`` is supplied, the whole sweep is recorded as exactly one runs-ledger
    row — ``success`` once the window is swept, or ``failed`` (with the outage message
    and the pages landed so far) if the breaker trips — so freshness, coverage, and
    resume context are queryable and the recorded window agrees with the durable cursor.
    """
    if feed not in _ITER_FACTORIES:
        raise ValueError(f"unknown feed {feed!r}; expected one of {sorted(_ITER_FACTORIES)}")
    end = end or datetime.now(timezone.utc)
    iter_factory = iter_factory or _ITER_FACTORIES[feed]
    cursor_path = cursor_path or _cursor_path(bronze_root, feed)
    os.makedirs(bronze_root, exist_ok=True)

    # Resume an in-flight sweep if one exists, else open a fresh one. On resume the
    # window/chunk end bounds come from the cursor, so paging stays stable.
    state = _load_cursor(cursor_path)
    if state is None:
        state = _new_sweep_state(feed, start, end, chunk_days)
        _save_cursor(cursor_path, state)
    else:
        logger.info("resuming bronze %s sweep at chunk %s..%s index %d",
                    feed, state["chunk_start"], state["chunk_end"], state["page_index"])

    # The recorded window is the campaign's pinned bounds (from the cursor on resume),
    # so the ledger row agrees with the durable cursor rather than a re-read clock.
    window_start = datetime.fromisoformat(state["window_start"])
    window_end = datetime.fromisoformat(state["window_end"])

    kwargs = dict(
        iter_factory=iter_factory, bronze_root=bronze_root, cursor_path=cursor_path,
        chunk_days=chunk_days, page_batch=page_batch, breaker_threshold=breaker_threshold,
        sleep=sleep, backoff_base=backoff_base, feed=feed,
    )
    if ledger is None:
        _run_campaign(state, handle=None, **kwargs)
    else:
        with ledger.run(stage="bronze_sweep", feed=feed,
                        window_start=window_start, window_end=window_end) as handle:
            _run_campaign(state, handle=handle, **kwargs)

    logger.info("bronze sweep complete for feed=%s", feed)
    return None
