"""Admission control for the one endpoint whose cost is not proportional to its output.

Every other read endpoint answers from a small rollup or a keyset page, so its work is
bounded by what it returns. ``/search`` is not: ranking a query costs ~0.5-1.5s of CPU
regardless of ``?limit=`` (measured: 1.05s at ``limit=1``, 1.21s at ``limit=200``), because
the cost is BM25 over the matched postings, not the rows served. That makes it the one
place where a public, unauthenticated caller can spend the box's CPU at will — and varying
``q`` varies the URL, so the edge cache (issue 177) cannot absorb it the way it absorbs the
parameterless aggregates.

**Why a concurrency cap rather than a cheaper query or a bound on the query itself.**
Issue 181 proposed an FTS prefilter; measured against the snapshot it cites, it gains
nothing — ``match_bm25`` already restricts its computation to the query terms' postings, so
scoring is not proportional to the catalog. Restructuring the join to rank at the index and
fetch wide rows only for the top-N gains ~1.2-1.7x, and every hand-rolled variant that got
further diverged from DuckDB's own results (it re-implements the tokenizer, Porter stemmer
and 571-entry stopword list, and mine dropped stopwords the macro keeps). Conjunctive
matching is not a remedy either: it returns *zero* rows for ordinary queries like "heap-based
buffer overflow in the linux kernel network driver". Bounding the query's *terms* or
*postings* fails for a different reason — no such unit separates a legitimate query from a
hostile one (a plausible 6-term analyst query out-costs an 8-term pathological one), and the
thresholds would sit inside the ~2x run-to-run variance of the measurements themselves.

So this bounds the **resource**, which needs no such threshold: at most :attr:`limit`
searches run at once, and the limit is derived from the host's cores rather than from any
timing. Callers beyond it wait briefly (a short overlap is normal and should not be shed)
and are then refused, so a burst degrades into visible, retryable ``503``s instead of a
queue that grows until the box stops answering anything at all.

This is deliberately **in-process**, not an edge rule. Issue 174 put the same reasoning on
the cache header: a contract that lives only in vendor configuration is invisible to the
repo, unversioned, and lost on any move off that vendor. Per-process is also the correct
grain under that decision's scaling path — replicas are independent readers of an immutable
snapshot, so each one protecting its own CPU is exactly right, with no shared state to
coordinate.
"""

import threading
from contextlib import contextmanager


class Admission:
    """A bounded number of concurrent holders, with a short wait before refusing.

    Not a rate limiter: it caps work *in flight*, not requests per interval. That is the
    quantity that maps to CPU, and unlike a rate it needs no per-client identity — which
    matters behind a CDN, where the origin sees the edge rather than the caller.
    """

    def __init__(self, limit, wait):
        if limit < 1:
            # A limit of 0 would refuse every search forever, and would do it silently at
            # request time. Fail where the misconfiguration is visible.
            raise ValueError(f"admission limit must be at least 1, got {limit}")
        self.limit = limit
        self.wait = wait
        self._semaphore = threading.BoundedSemaphore(limit)

    @contextmanager
    def admit(self):
        """Yield ``True`` if this caller may proceed, ``False`` if it must be refused.

        Yielding a flag rather than raising keeps the refusal an ordinary branch at the call
        site, next to the endpoint's other early returns, instead of an exception threaded
        through a body that already catches its own. The slot is released on exit whenever
        one was taken — including when the body raises, since a permit lost on the error
        path would turn a transient failure into permanent unavailability.
        """
        acquired = self._semaphore.acquire(timeout=self.wait)
        try:
            yield acquired
        finally:
            if acquired:
                self._semaphore.release()
