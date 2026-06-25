"""Migration validation harness — the equivalence gate before cutover (issue 008).

Builds the new tier (silver -> *scratch* gold) **alongside** the live warehouse, then
asserts it reproduces what the legacy pipeline produced, on two independent checks:

1. **Count parity (the checkpoint oracle).** The migrated star's record counts must
   reproduce the CVE / CPE / CVSS totals the pipeline recorded in its checkpoint:
   ``cve_fact`` ↔ ``totalCVEs``, ``cve_cpe_bridge`` ↔ ``totalCPEs``,
   ``cve_cvss_bridge`` ↔ ``totalCVSS``. A mismatch (beyond an optional operator-accepted
   tolerance) blocks cutover.
2. **md5 key parity (spot-check vs the legacy warehouse).** The surrogate keys are
   deterministic md5 hashes of identity fields; the silver build must hash *identically*
   to the JSON build. We ATTACH the live warehouse read-only and confirm that every
   product / CVSS profile present in *both* stars carries the same key — a regression
   guard that the silver path didn't drift normalization.

The build never touches the live warehouse: it writes a scratch DuckDB file and opens
the live one ``READ_ONLY``. Promotion is a separate, human-gated step
(:mod:`src.migrate.cutover`). The :class:`ValidationReport` is designed to be printed for
the HITL reviewer and consumed by the cutover gate (:attr:`ValidationReport.passed`).
"""

import os
from dataclasses import dataclass, field

import duckdb

from ..config.config import OUTPUT_DIR, SILVER_DIR
from ..load.run_load import DEFAULT_DB_PATH, DEFAULT_SCRATCH_DB_PATH, run_from_silver
from ..logging_config import get_logger
from .checkpoint import Checkpoint, read_checkpoint

logger = get_logger(__name__)

# Which star table reproduces each checkpoint total. The bridges are the per-record
# grains the checkpoint counts (one CPE-match row, one CVSS row); cve_fact is one row
# per CVE. On well-formed deduped data these reproduce the store totals exactly.
CHECKPOINT_TO_STAR = (
    ("CVE", "total_cves", "cve_fact"),
    ("CPE", "total_cpes", "cve_cpe_bridge"),
    ("CVSS", "total_cvss", "cve_cvss_bridge"),
)

# Dims whose md5 surrogate key is spot-checked for parity, with the identity columns the
# key hashes over. ``update`` is a SQL keyword, so it is quoted.
_MD5_SPECS = (
    ("cpe_dim", "cpe_key",
     ("part", "vendor", "product", "version", '"update"', "edition",
      "target_software", "target_hardware")),
    ("cvss_dim", "cvss_key", ("cvss_version", "vector_string")),
)


@dataclass(frozen=True)
class CountResult:
    """One checkpoint total vs the migrated star table that should reproduce it."""

    measure: str        # "CVE" / "CPE" / "CVSS"
    table: str          # the star table compared
    expected: int       # the checkpoint total
    actual: int         # the migrated star count
    tolerance: int      # operator-accepted absolute delta (0 = exact)
    allow_superset: bool = False  # accept actual >= expected (a fresher superset)

    @property
    def delta(self):
        return self.actual - self.expected

    @property
    def ok(self):
        # In superset mode the migrated tier may legitimately carry *more* than the
        # checkpoint (bronze captured later), so only a shortfall is a failure.
        if self.allow_superset:
            return self.delta >= 0
        return abs(self.delta) <= self.tolerance


@dataclass(frozen=True)
class Md5Result:
    """md5 key parity for one dim, spot-checked over its overlap with the legacy star."""

    table: str
    key: str
    checked: int        # rows present in both stars (the intersection compared)
    mismatches: int     # of those, how many carry a different key

    @property
    def ok(self):
        # A spot-check that compared nothing proves nothing — require a non-empty overlap.
        return self.checked > 0 and self.mismatches == 0


@dataclass
class ValidationReport:
    """The full validation outcome — printed for the reviewer, gates the cutover."""

    checkpoint: Checkpoint
    star_counts: dict
    count_results: list = field(default_factory=list)
    md5_results: list = field(default_factory=list)
    legacy_warehouse: str | None = None
    scratch_warehouse: str | None = None
    mode: str = "exact"               # "exact" or "superset"
    loss_count: int | None = None     # CVEs in the live warehouse missing from migrated

    @property
    def counts_ok(self):
        return all(r.ok for r in self.count_results)

    @property
    def md5_ok(self):
        return bool(self.md5_results) and all(r.ok for r in self.md5_results)

    @property
    def no_loss_ok(self):
        """Superset gate: no CVE in the live warehouse is absent from the migrated tier."""
        return self.loss_count == 0

    @property
    def passed(self):
        """The cutover gate.

        Exact mode: every count reproduces the checkpoint and every key spot-check holds.
        Superset mode: the migrated tier loses nothing (live ⊆ migrated), every key
        spot-check holds, and every count is at least the checkpoint (a fresher superset).
        """
        base = self.counts_ok and self.md5_ok
        if self.mode == "superset":
            return base and self.no_loss_ok
        return base

    def summary(self):
        """A human-readable report for the HITL reviewer."""
        lines = ["Migration validation report", "=" * 40,
                 f"  mode: {self.mode}",
                 f"  checkpoint @ {self.checkpoint.last_updated_at}",
                 f"  scratch warehouse: {self.scratch_warehouse}",
                 f"  legacy warehouse:  {self.legacy_warehouse}", ""]
        heading = ("Count parity (migrated star >= checkpoint totals):" if self.mode == "superset"
                   else "Count parity (migrated star vs checkpoint totals):")
        lines.append(heading)
        for r in self.count_results:
            mark = "OK " if r.ok else "FAIL"
            lines.append(f"  [{mark}] {r.measure:<4} {r.table:<16} "
                         f"expected={r.expected:,} actual={r.actual:,} delta={r.delta:+,}"
                         + (f" (tol {r.tolerance})" if r.tolerance else ""))
        if self.mode == "superset":
            lines.append("")
            lines.append("No-loss check (every live CVE present in migrated):")
            if self.loss_count is None:
                lines.append("  [FAIL] not checked (legacy warehouse missing?)")
            else:
                mark = "OK " if self.no_loss_ok else "FAIL"
                lines.append(f"  [{mark}] CVEs in live but absent from migrated: {self.loss_count:,}")
        lines.append("")
        lines.append("md5 key parity (spot-check vs legacy warehouse):")
        if not self.md5_results:
            lines.append("  [FAIL] no spot-check performed (legacy warehouse missing?)")
        for r in self.md5_results:
            mark = "OK " if r.ok else "FAIL"
            lines.append(f"  [{mark}] {r.table:<10} checked={r.checked:,} "
                         f"mismatches={r.mismatches:,}")
        lines.append("")
        lines.append(f"RESULT: {'PASS' if self.passed else 'FAIL'} "
                     f"-- cutover {'permitted (pending human review)' if self.passed else 'BLOCKED'}")
        return "\n".join(lines)


def check_counts(star_counts, checkpoint, tolerance=0, allow_superset=False):
    """Compare the migrated star counts to the checkpoint totals. Pure."""
    results = []
    for measure, attr, table in CHECKPOINT_TO_STAR:
        results.append(CountResult(
            measure=measure, table=table,
            expected=getattr(checkpoint, attr),
            actual=int(star_counts.get(table, 0)),
            tolerance=tolerance, allow_superset=allow_superset,
        ))
    return results


def spot_check_md5(con, *, base="main", other):
    """Compare md5 keys between two attached schemas, dim by dim.

    ``con`` must have both ``base`` (the migrated star) and ``other`` (the legacy
    warehouse, ATTACH-ed read-only) visible. For each dim, joins on the identity columns
    (NULL-safe) and counts how many shared rows carry a different key. Returns
    ``list[Md5Result]``.
    """
    results = []
    for table, key, identity in _MD5_SPECS:
        on = " AND ".join(f"m.{c} IS NOT DISTINCT FROM l.{c}" for c in identity)
        checked, mismatches = con.execute(
            f"SELECT count(*), count(*) FILTER (WHERE m.{key} <> l.{key}) "
            f"FROM {base}.{table} m JOIN {other}.{table} l ON {on}"
        ).fetchone()
        results.append(Md5Result(table=table, key=key,
                                 checked=int(checked), mismatches=int(mismatches)))
    return results


def build_scratch_gold(silver_dir=SILVER_DIR, scratch_db_path=DEFAULT_SCRATCH_DB_PATH):
    """Build the new tier (silver -> scratch gold), leaving the live warehouse untouched.

    Thin wrapper over :func:`src.load.run_load.run_from_silver`; returns the star/marts
    row counts. Separated out so the orchestration reads top-down.
    """
    logger.info("validation: building scratch gold at %s from silver %s",
                scratch_db_path, silver_dir)
    return run_from_silver(silver_dir=silver_dir, db_path=scratch_db_path)


def validate_migration(*, silver_dir=SILVER_DIR, processed_dir=OUTPUT_DIR,
                       scratch_db_path=DEFAULT_SCRATCH_DB_PATH,
                       live_db_path=DEFAULT_DB_PATH, tolerance=0, mode="exact",
                       checkpoint=None, star_counts=None):
    """Run the full validation and return a :class:`ValidationReport` (no promotion).

    Builds scratch gold from silver (unless ``star_counts`` is supplied to reuse an
    existing build), reads the checkpoint (unless supplied), checks count parity, then
    ATTACHes the live warehouse read-only for the md5 key spot-check. Never writes to the
    live warehouse.

    ``mode`` is ``"exact"`` (counts must reproduce the checkpoint within ``tolerance``) or
    ``"superset"`` (the migrated tier may carry *more* than the checkpoint -- a fresher
    bronze capture -- provided it loses nothing: every live CVE is still present and keys
    still match). Superset mode adds the no-loss check against the live warehouse.
    """
    allow_superset = mode == "superset"
    if checkpoint is None:
        checkpoint = read_checkpoint(processed_dir)
    if star_counts is None:
        star_counts = build_scratch_gold(silver_dir, scratch_db_path)

    count_results = check_counts(star_counts, checkpoint, tolerance=tolerance,
                                 allow_superset=allow_superset)

    md5_results = []
    loss_count = None
    if os.path.exists(live_db_path) and os.path.exists(scratch_db_path):
        con = duckdb.connect(scratch_db_path, read_only=True)
        try:
            # ATTACH does not accept bind parameters; inline the path, single-quote-escaped.
            attach_path = live_db_path.replace("\\", "/").replace("'", "''")
            con.execute(f"ATTACH '{attach_path}' AS legacy (READ_ONLY)")
            md5_results = spot_check_md5(con, base="main", other="legacy")
            if allow_superset:
                loss_count = con.execute(
                    "SELECT count(*) FROM legacy.cve_fact l "
                    "LEFT JOIN main.cve_fact m USING (cve_id) WHERE m.cve_id IS NULL"
                ).fetchone()[0]
        finally:
            con.close()
    else:
        logger.warning("validation: skipping md5 spot-check (live=%s scratch=%s)",
                       os.path.exists(live_db_path), os.path.exists(scratch_db_path))

    report = ValidationReport(
        checkpoint=checkpoint, star_counts=star_counts,
        count_results=count_results, md5_results=md5_results,
        legacy_warehouse=live_db_path, scratch_warehouse=scratch_db_path,
        mode=mode, loss_count=loss_count,
    )
    logger.info("validation complete: mode=%s passed=%s", mode, report.passed)
    return report
