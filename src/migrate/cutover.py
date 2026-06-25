"""Strangler cutover — promote the validated tier and archive the legacy stores (issue 008).

The live warehouse stays authoritative until validation passes; this module performs the
swap, but only behind two gates:

* the :class:`~src.migrate.validate.ValidationReport` must have ``passed`` (count + md5
  parity held), and
* the operator must pass ``confirm=True`` — promotion is HITL, never automatic.

On promotion it (1) **archives** the legacy JSON stores — moved into a timestamped
archive directory, *retained, not deleted*, so they remain available through the grace
period before eventual retirement — and (2) atomically replaces the live warehouse with
the validated scratch build. After cutover, silver is the source of truth and the gold
warehouse is rebuilt from it (``python -m src.load --silver``).
"""

import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..config.config import OUTPUT_DIR
from ..load.run_load import DATA_DIR, DEFAULT_DB_PATH, DEFAULT_SCRATCH_DB_PATH
from ..logging_config import get_logger

logger = get_logger(__name__)

# Default home for archived legacy stores (retained for the grace period).
DEFAULT_ARCHIVE_DIR = os.path.join(DATA_DIR, "archive")

# The legacy JSON-store artifacts archived on cutover (the checkpoint is kept as the
# validation evidence alongside the stores it described).
LEGACY_STORE_FILES = (
    "cve_store.json", "cpe_store.json", "cvss_store.json",
    "cpe_dictionary_store.json", "checkpoint.json",
)


class CutoverBlocked(Exception):
    """Raised when promotion is attempted before validation passed."""


class CutoverNotConfirmed(Exception):
    """Raised when promotion is attempted without explicit human confirmation."""


@dataclass(frozen=True)
class CutoverResult:
    """What the cutover did — the evidence record for the HITL operator."""

    promoted_to: str            # the live warehouse path now holding the migrated tier
    archived_to: str            # the timestamped archive directory
    archived_files: list = field(default_factory=list)

    def summary(self):
        files = ", ".join(os.path.basename(f) for f in self.archived_files) or "(none)"
        return (f"Cutover complete.\n"
                f"  promoted scratch -> live: {self.promoted_to}\n"
                f"  archived legacy stores (retained): {self.archived_to}\n"
                f"  archived: {files}")


def archive_legacy_stores(processed_dir=OUTPUT_DIR, archive_dir=DEFAULT_ARCHIVE_DIR,
                          *, clock=None):
    """Move the legacy JSON stores into a timestamped archive dir (retained, not deleted).

    Returns ``(archive_subdir, moved_files)``. Stores that are absent are simply skipped.
    """
    clock = clock or (lambda: datetime.now(timezone.utc))
    stamp = clock().strftime("%Y%m%dT%H%M%SZ")
    subdir = os.path.join(archive_dir, f"processed-{stamp}")
    os.makedirs(subdir, exist_ok=True)

    moved = []
    for name in LEGACY_STORE_FILES:
        src = os.path.join(processed_dir, name)
        if os.path.exists(src):
            dst = os.path.join(subdir, name)
            shutil.move(src, dst)
            moved.append(dst)
    logger.info("cutover: archived %d legacy store file(s) to %s (retained)", len(moved), subdir)
    return subdir, moved


def _promote_warehouse(scratch_db_path, live_db_path):
    """Atomically replace the live warehouse with the validated scratch build."""
    if not os.path.exists(scratch_db_path):
        raise CutoverBlocked(f"no validated scratch warehouse at {scratch_db_path}")
    os.makedirs(os.path.dirname(live_db_path), exist_ok=True)
    # Clear any stale write-ahead log on either side so the promoted DB opens clean.
    for wal in (live_db_path + ".wal", scratch_db_path + ".wal"):
        if os.path.exists(wal):
            os.remove(wal)
    os.replace(scratch_db_path, live_db_path)  # atomic on the same filesystem
    logger.info("cutover: promoted scratch warehouse -> live at %s", live_db_path)


def promote(report, *, scratch_db_path=DEFAULT_SCRATCH_DB_PATH,
            live_db_path=DEFAULT_DB_PATH, processed_dir=OUTPUT_DIR,
            archive_dir=DEFAULT_ARCHIVE_DIR, confirm=False, clock=None):
    """Promote the validated tier under the two cutover gates. Returns a :class:`CutoverResult`.

    Raises :class:`CutoverBlocked` if ``report`` did not pass validation, and
    :class:`CutoverNotConfirmed` if ``confirm`` is not ``True`` (promotion is HITL). On
    success: archives the legacy stores (retained) then atomically swaps in the migrated
    warehouse.
    """
    if not getattr(report, "passed", False):
        raise CutoverBlocked("validation did not pass -- cutover blocked")
    if confirm is not True:
        raise CutoverNotConfirmed("promotion requires explicit human confirmation (confirm=True)")
    # Confirm the validated build is present *before* archiving, so a missing scratch
    # warehouse never leaves the stores half-archived with no promotion.
    if not os.path.exists(scratch_db_path):
        raise CutoverBlocked(f"no validated scratch warehouse at {scratch_db_path}")

    archive_subdir, moved = archive_legacy_stores(processed_dir, archive_dir, clock=clock)
    _promote_warehouse(scratch_db_path, live_db_path)

    result = CutoverResult(promoted_to=live_db_path, archived_to=archive_subdir,
                           archived_files=moved)
    logger.info("cutover: %s", result.summary().replace("\n", " | "))
    return result
