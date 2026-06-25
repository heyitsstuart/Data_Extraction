"""``python -m src.migrate`` — the migration & validation harness CLI (issue 008).

Subcommands:

* ``validate`` — build scratch gold from silver alongside the live warehouse and check
  count + md5 key parity. Prints the report; exits non-zero if validation fails. Never
  touches the live warehouse.
* ``lineage``  — rebuild silver from bronze and gold from silver, offline (the lineage
  demo). Never touches the live warehouse.
* ``promote``  — validate, then (only on a clean pass *and* ``--confirm``) archive the
  legacy stores and swap in the migrated warehouse. HITL.

All three default to the configured tiers; flags override paths for dry runs.
"""

import argparse

from ..config.config import BRONZE_DIR, OUTPUT_DIR, SILVER_DIR
from ..ledger.runs_ledger import RunsLedger
from ..load.run_load import DEFAULT_DB_PATH, DEFAULT_SCRATCH_DB_PATH
from ..logging_config import configure_logging
from .cutover import DEFAULT_ARCHIVE_DIR, promote
from .lineage import demonstrate_lineage
from .validate import validate_migration


def _add_common(p):
    p.add_argument("--silver-dir", default=SILVER_DIR)
    p.add_argument("--processed-dir", default=OUTPUT_DIR)
    p.add_argument("--scratch-db", default=DEFAULT_SCRATCH_DB_PATH)
    p.add_argument("--live-db", default=DEFAULT_DB_PATH)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m src.migrate",
        description="Migration & validation harness (issue 008): validate silver->gold "
                    "equivalence, demonstrate lineage, and perform the strangler cutover.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="validate the migrated tier (no promotion)")
    _add_common(v)
    v.add_argument("--tolerance", type=int, default=0,
                   help="accepted absolute count delta vs the checkpoint (default: 0/exact)")
    v.add_argument("--allow-superset", action="store_true",
                   help="accept a fresher, non-lossy superset (counts >= checkpoint, "
                        "live ⊆ migrated, keys match) instead of exact count parity")

    g = sub.add_parser("lineage", help="rebuild silver<-bronze and gold<-silver, offline")
    g.add_argument("--bronze-root", default=BRONZE_DIR)
    g.add_argument("--silver-dir", default=SILVER_DIR)
    g.add_argument("--processed-dir", default=OUTPUT_DIR)
    g.add_argument("--scratch-db", default=DEFAULT_SCRATCH_DB_PATH)
    g.add_argument("--keep-silver", action="store_true",
                   help="do not wipe silver first (incremental top-up instead of clean rebuild)")
    g.add_argument("--with-legacy-union", action="store_true",
                   help="also fold the legacy JSON stores into silver (offline gap fill)")

    p = sub.add_parser("promote", help="validate then (with --confirm) cut over to the new tier")
    _add_common(p)
    p.add_argument("--tolerance", type=int, default=0)
    p.add_argument("--allow-superset", action="store_true",
                   help="accept a fresher, non-lossy superset instead of exact count parity")
    p.add_argument("--archive-dir", default=DEFAULT_ARCHIVE_DIR)
    p.add_argument("--confirm", action="store_true",
                   help="required to actually promote -- without it, promote is a dry run")
    return parser


def _cmd_validate(args):
    report = validate_migration(
        silver_dir=args.silver_dir, processed_dir=args.processed_dir,
        scratch_db_path=args.scratch_db, live_db_path=args.live_db, tolerance=args.tolerance,
        mode="superset" if args.allow_superset else "exact",
    )
    print(report.summary())
    return 0 if report.passed else 1


def _cmd_lineage(args):
    result = demonstrate_lineage(
        bronze_root=args.bronze_root, silver_root=args.silver_dir,
        scratch_db_path=args.scratch_db, processed_dir=args.processed_dir,
        ledger=RunsLedger(), wipe_silver=not args.keep_silver,
        with_legacy_union=args.with_legacy_union,
    )
    print(result.summary())
    return 0


def _cmd_promote(args):
    report = validate_migration(
        silver_dir=args.silver_dir, processed_dir=args.processed_dir,
        scratch_db_path=args.scratch_db, live_db_path=args.live_db, tolerance=args.tolerance,
        mode="superset" if args.allow_superset else "exact",
    )
    print(report.summary())
    if not report.passed:
        print("\nValidation FAILED -- cutover blocked. Nothing was promoted.")
        return 1
    if not args.confirm:
        print("\nValidation PASSED. Re-run with --confirm to archive the legacy stores "
              "and swap in the migrated warehouse (HITL).")
        return 0
    result = promote(report, scratch_db_path=args.scratch_db, live_db_path=args.live_db,
                     processed_dir=args.processed_dir, archive_dir=args.archive_dir,
                     confirm=True)
    print("\n" + result.summary())
    return 0


_COMMANDS = {"validate": _cmd_validate, "lineage": _cmd_lineage, "promote": _cmd_promote}


def main(argv=None):
    args = build_parser().parse_args(argv)
    configure_logging()
    return _COMMANDS[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
