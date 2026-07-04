"""Per-stage cross-process lock — never a second run of the same job at once.

The refresh jobs (KEV, EPSS, CWE, CPE-dictionary) and the bulk download run on schedules.
Nothing stopped two instances of the *same* stage from overlapping — a slow run plus the
next tick, or a careless manual re-run — and a double run doubles the NVD request rate
(429 storms) and races two writers onto the same full-snapshot Parquet, last-writer-wins.
The runs ledger only records a row *after* a run ends, so it is no help *while* one is in
flight. This module fills that gap with a lockfile held for exactly the run's duration.

Acquisition is atomic: ``os.open`` with ``O_CREAT | O_EXCL`` either creates the lockfile
or fails because a holder exists — no check-then-write race. The file carries the holder's
pid and start time, so a lock left behind by a *crashed* run (its pid no longer alive) is
detected as stale and stolen, rather than wedging the schedule forever. A live holder is
respected: :class:`StageAlreadyRunning` is raised and the caller exits without doing work.
"""

import json
import os
import socket
from datetime import datetime, timezone

from ..config.config import LOCK_DIR
from ..logging_config import get_logger

logger = get_logger(__name__)


class StageAlreadyRunning(RuntimeError):
    """Raised on acquire when a *live* instance of the stage already holds the lock.

    ``info`` carries the holder's recorded ``{pid, host, stage, started_at}`` (or ``None``
    if the lockfile could not be read) so the caller can report who is running.
    """

    def __init__(self, stage, info):
        self.stage = stage
        self.info = info
        holder = f"pid {info.get('pid')} on {info.get('host')} since {info.get('started_at')}" \
            if info else "an unknown process"
        super().__init__(f"stage {stage!r} is already running ({holder})")


def _pid_alive(pid):
    """Best-effort: is a process with ``pid`` currently running? (cross-platform)."""
    if not pid or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes  # stdlib; imported lazily so POSIX never pays for it
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False  # no such process (or fully exited)
        try:
            code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return code.value == STILL_ACTIVE
            return True
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists but owned by someone else
    return True


class StageLock:
    """Context manager holding an exclusive lock for ``stage`` while a run executes.

    ``with StageLock("epss_refresh"):`` acquires on entry (raising
    :class:`StageAlreadyRunning` if a live holder exists) and releases on exit. A lockfile
    whose recorded pid is no longer alive is treated as stale and reclaimed, so a crashed
    run does not block the next scheduled one.
    """

    def __init__(self, stage, *, lock_dir=LOCK_DIR):
        self.stage = stage
        self.lock_dir = lock_dir
        self.path = os.path.join(lock_dir, f"{stage}.lock")
        self._pid = os.getpid()

    def _read(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _is_stale(self, info):
        # Unreadable/corrupt lockfile, or a holder whose process is gone -> reclaimable.
        return info is None or not _pid_alive(info.get("pid"))

    def acquire(self):
        os.makedirs(self.lock_dir, exist_ok=True)
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                info = self._read()
                if not self._is_stale(info):
                    raise StageAlreadyRunning(self.stage, info)
                # Stale: the recorded holder crashed. Reclaim and retry the create.
                logger.warning("stage lock: reclaiming stale %s lock (holder %s gone)",
                               self.stage, (info or {}).get("pid"))
                try:
                    os.remove(self.path)
                except FileNotFoundError:
                    pass  # another waiter reclaimed it first; loop and try to create
                continue
            else:
                payload = {"pid": self._pid, "host": socket.gethostname(),
                           "stage": self.stage,
                           "started_at": datetime.now(timezone.utc).isoformat()}
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(payload, f)
                logger.info("stage lock: acquired %s (pid %d)", self.stage, self._pid)
                return self

    def release(self):
        # Only remove the lock if we still own it (guard against deleting a lock that was
        # reclaimed from us after we were presumed crashed).
        info = self._read()
        if info is not None and info.get("pid") != self._pid:
            return
        try:
            os.remove(self.path)
            logger.info("stage lock: released %s", self.stage)
        except FileNotFoundError:
            pass

    def __enter__(self):
        return self.acquire()

    def __exit__(self, *exc):
        self.release()
        return False
