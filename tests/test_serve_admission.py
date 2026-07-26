"""Tests for /search admission control (issue 181).

`/search` costs ~0.5-1.5s of CPU per distinct query and cannot be made materially cheaper:
the FTS prefilter the issue proposed gains nothing (match_bm25 already restricts to the
query terms' postings), restructuring the join gains ~1.2-1.7x, and conjunctive matching
returns zero rows for ordinary queries. It is also cache-defeatable by construction, since
varying `q` varies the URL. So the bound is on the **resource** rather than on the query:
a cap on concurrent searches, sized off the box's cores, which needs no per-query threshold
tuned to timings that vary 2x between runs.

Unit-level here; the endpoint's 503 + Retry-After is asserted in test_serve_search.py.
"""

import threading

import pytest

from src.serve.admission import Admission


def test_admits_up_to_the_limit_and_refuses_beyond_it():
    """The whole point: the (limit+1)-th concurrent search is refused, not queued forever."""
    admission = Admission(limit=2, wait=0)

    with admission.admit() as first, admission.admit() as second:
        assert first is True
        assert second is True
        with admission.admit() as third:
            assert third is False, "a third concurrent search must be refused"


def test_a_released_slot_is_reusable():
    """Refusal is backpressure, not a fuse — capacity returns when a search finishes."""
    admission = Admission(limit=1, wait=0)

    with admission.admit() as admitted:
        assert admitted is True
        with admission.admit() as denied:
            assert denied is False

    # The first search has finished; the next caller gets its slot.
    with admission.admit() as admitted:
        assert admitted is True


def test_a_refused_attempt_does_not_consume_a_slot():
    """A refusal that leaked a permit would turn a busy moment into permanent 503s."""
    admission = Admission(limit=1, wait=0)

    with admission.admit():
        for _ in range(5):
            with admission.admit() as denied:
                assert denied is False

    with admission.admit() as admitted:
        assert admitted is True


def test_a_slot_is_released_even_when_the_search_raises():
    """The search body can raise (duckdb errors are handled downstream); a permit lost on
    the exception path would degrade the endpoint permanently rather than transiently."""
    admission = Admission(limit=1, wait=0)

    with pytest.raises(RuntimeError):
        with admission.admit():
            raise RuntimeError("query blew up")

    with admission.admit() as admitted:
        assert admitted is True


def test_a_waiting_caller_is_admitted_when_a_slot_frees_within_the_wait():
    """`wait` is what stops a brief overlap becoming a refusal: two searches arriving
    together should both be served when one finishes promptly, not one of them shed."""
    admission = Admission(limit=1, wait=5)
    released = threading.Event()

    def hold():
        with admission.admit():
            released.set()
            threading.Event().wait(0.05)

    holder = threading.Thread(target=hold)
    holder.start()
    released.wait(timeout=5)

    with admission.admit() as admitted:
        assert admitted is True, "should have waited for the slot rather than refusing"
    holder.join()


def test_limit_below_one_is_rejected_rather_than_silently_disabling_search():
    """A misconfigured limit of 0 would refuse every search forever. Fail at construction,
    where it is diagnosable, not per request."""
    with pytest.raises(ValueError):
        Admission(limit=0, wait=0)
