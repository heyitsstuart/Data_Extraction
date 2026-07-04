"""Tests for the per-stage cross-process run lock.

The lock stops a second run of the *same* stage from overlapping the first (the pipeline's
"never a second run of the same job" rule). These drive a temp lock dir: a live holder is
refused, release lets the next run acquire, a crashed holder's lock is reclaimed, and the
context manager releases on exception. No processes are actually spawned; staleness is
exercised by planting a lockfile with a dead pid.
"""

import json
import os

import pytest

from src.ledger.stage_lock import StageAlreadyRunning, StageLock


def _plant(lock_dir, stage, pid):
    os.makedirs(lock_dir, exist_ok=True)
    with open(os.path.join(lock_dir, f"{stage}.lock"), "w", encoding="utf-8") as f:
        json.dump({"pid": pid, "host": "h", "stage": stage, "started_at": "t"}, f)


def test_second_acquire_while_held_is_refused(tmp_path):
    d = str(tmp_path / "locks")
    with StageLock("epss_refresh", lock_dir=d):
        with pytest.raises(StageAlreadyRunning):
            StageLock("epss_refresh", lock_dir=d).acquire()


def test_release_allows_reacquire(tmp_path):
    d = str(tmp_path / "locks")
    with StageLock("kev_refresh", lock_dir=d):
        pass
    # No holder now — a fresh acquire succeeds and leaves no lockfile behind on exit.
    with StageLock("kev_refresh", lock_dir=d):
        assert os.path.exists(os.path.join(d, "kev_refresh.lock"))
    assert not os.path.exists(os.path.join(d, "kev_refresh.lock"))


def test_different_stages_do_not_block_each_other(tmp_path):
    d = str(tmp_path / "locks")
    with StageLock("epss_refresh", lock_dir=d):
        with StageLock("kev_refresh", lock_dir=d):  # different stage — no conflict
            pass


def test_stale_lock_from_dead_holder_is_reclaimed(tmp_path):
    d = str(tmp_path / "locks")
    _plant(d, "cwe_refresh", pid=2**31 - 1)  # a pid that is not running
    with StageLock("cwe_refresh", lock_dir=d) as lock:  # reclaims instead of raising
        info = json.load(open(lock.path, encoding="utf-8"))
        assert info["pid"] == os.getpid()  # now held by us


def test_release_on_exception_frees_the_lock(tmp_path):
    d = str(tmp_path / "locks")
    with pytest.raises(ValueError):
        with StageLock("dictionary_refresh", lock_dir=d):
            raise ValueError("boom")
    assert not os.path.exists(os.path.join(d, "dictionary_refresh.lock"))


def test_refresh_cli_returns_exit_locked_and_skips_work(tmp_path):
    from src.silver.refresh_epss import EXIT_LOCKED, main

    d = str(tmp_path / "locks")
    _plant(d, "epss_refresh", pid=os.getpid())  # a live holder blocks the run
    ran = []
    code = main(["--silver-root", str(tmp_path / "silver")],
                refresh=lambda **kw: ran.append(1),
                ledger_factory=lambda: None,
                lock=StageLock("epss_refresh", lock_dir=d))
    assert code == EXIT_LOCKED
    assert ran == []  # the refresh body never executed
