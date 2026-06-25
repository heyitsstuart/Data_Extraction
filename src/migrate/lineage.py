"""Live lineage demonstration — reproducibility from bronze (issue 008 capstone).

The migration's lineage story: *bronze begins at migration; pre-migration history roots
at the bronze captured during the mass-mod sweep.* This module makes that story runnable:
it rebuilds silver from bronze and gold from silver, end to end, **with no network**.

* ``silver <- bronze``  : :func:`src.silver.from_bronze.build_silver_from_bronze`
* ``gold   <- silver``  : :func:`src.load.run_load.run_from_silver` (into the scratch DB)

Neither stage makes an API call — they read local files and apply pure transforms — so a
fresh checkout of bronze can regenerate the entire warehouse offline. The optional
legacy-store union folds in any CVEs the mass-mod sweep did not re-emit (also offline,
reading the JSON stores from disk).
"""

import shutil
from dataclasses import dataclass

from ..config.config import BRONZE_DIR, OUTPUT_DIR, SILVER_DIR
from ..load.run_load import DEFAULT_SCRATCH_DB_PATH, run_from_silver
from ..logging_config import get_logger
from ..silver.from_bronze import build_silver_from_bronze
from ..silver.legacy_union import union_legacy_into_silver
from ..store.backends import FilesystemBackend

logger = get_logger(__name__)


@dataclass
class LineageResult:
    """Evidence that the warehouse regenerated from bronze, offline."""

    silver_summary: dict
    legacy_union_summary: dict | None
    gold_counts: dict
    scratch_warehouse: str

    def summary(self):
        lines = ["Lineage rebuild (offline) complete",
                 f"  silver <- bronze: {self.silver_summary['envelopes']:,} envelope(s) "
                 f"-> {self.silver_summary['rows_out']:,} silver row(s)"]
        if self.legacy_union_summary is not None:
            lines.append(f"  silver <- legacy union: +{self.legacy_union_summary['rows_out']:,} "
                         f"row(s) (gap fill)")
        lines.append(f"  gold <- silver: cve_fact={self.gold_counts.get('cve_fact', 0):,} "
                     f"into {self.scratch_warehouse}")
        return "\n".join(lines)


def demonstrate_lineage(*, bronze_root=BRONZE_DIR, silver_root=SILVER_DIR,
                        scratch_db_path=DEFAULT_SCRATCH_DB_PATH, processed_dir=OUTPUT_DIR,
                        ledger=None, wipe_silver=True, with_legacy_union=False,
                        flush_every=25):
    """Rebuild silver from bronze and gold from silver, offline. Returns a :class:`LineageResult`.

    With ``wipe_silver`` (default) the silver tier is deleted first, so the rebuild is
    demonstrably *from bronze*, not an incremental top-up. With ``with_legacy_union`` the
    legacy JSON stores are also folded in (offline) to fill any gap the mass-mod sweep
    missed. No stage makes a network call.
    """
    if wipe_silver:
        logger.info("lineage: wiping silver tier at %s for a clean from-bronze rebuild",
                    silver_root)
        shutil.rmtree(silver_root, ignore_errors=True)

    silver_summary = build_silver_from_bronze(
        bronze_root=bronze_root, silver_root=silver_root,
        ledger=ledger, flush_every=flush_every,
    )

    legacy_union_summary = None
    if with_legacy_union:
        legacy_union_summary = union_legacy_into_silver(
            backend=FilesystemBackend(processed_dir), silver_root=silver_root, ledger=ledger,
        )

    gold_counts = run_from_silver(silver_dir=silver_root, db_path=scratch_db_path)

    result = LineageResult(silver_summary=silver_summary,
                           legacy_union_summary=legacy_union_summary,
                           gold_counts=gold_counts, scratch_warehouse=scratch_db_path)
    logger.info("lineage: %s", result.summary().replace("\n", " | "))
    return result
