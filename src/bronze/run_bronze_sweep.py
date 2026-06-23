"""Operational entrypoint for the bronze sweep — the launcher for issue 004.

The sweep itself (issue 002) and the runs ledger (issue 003) are libraries; this is
the thin command an operator actually runs to land the mass-modification bronze
bootstrap and to check on it. It is the missing glue issue 004 assumed already
existed: it configures logging so a multi-hour run is observable, constructs and
*injects* a real :class:`RunsLedger` so the run is recorded (freshness/coverage), and
turns a tripped circuit breaker into a clean, non-zero "re-run to resume" exit rather
than a stack trace.

    # kick off (or resume — same command) the modified-feed bootstrap sweep
    python -m src.bronze --since 2026-06-10

    # check progress at any time (cursor position + last recorded run)
    python -m src.bronze --status

Resuming is just re-running the same ``--since`` command: the durable cursor under
``data/bronze/`` makes the sweep pick up exactly where it stopped, so an operator
never has to reconstruct state by hand.
"""

import argparse
from datetime import datetime, timezone

from ..config.config import BRONZE_DIR
from ..logging_config import configure_logging, get_logger
from ..ledger.runs_ledger import RunsLedger
from .sweep import run_sweep, CircuitOpen, _cursor_path, _load_cursor

logger = get_logger(__name__)

# A tripped breaker / interrupted sweep is resumable, not a crash — give it a distinct
# exit code so a wrapper script can tell "retry me later" from "real failure".
EXIT_OK = 0
EXIT_RESUMABLE = 2


def _parse_dt(s):
    """Parse an ISO date/datetime, defaulting a naive value to UTC (the sweep's clock)."""
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m src.bronze",
        description="Launch or resume the resumable bronze sweep, or check its status. "
                    "Resuming is just re-running the same --since command.",
    )
    parser.add_argument(
        "--since",
        help="ISO date/datetime for the sweep window start (e.g. 2026-06-10). "
             "Required to start/resume a sweep; for the mass-mod bootstrap, set it just "
             "before the mass-modification timestamp.",
    )
    parser.add_argument(
        "--until", default=None,
        help="ISO date/datetime for the window end (default: now, pinned for the campaign).",
    )
    parser.add_argument(
        "--feed", choices=("modified", "published"), default="modified",
        help="NVD feed to sweep (default: %(default)s — the bootstrap uses the modified feed).",
    )
    parser.add_argument(
        "--bronze-root", default=BRONZE_DIR,
        help="Bronze landing root (default: %(default)s).",
    )
    parser.add_argument(
        "--status", action="store_true",
        help="Print the sweep's cursor position and last recorded run, then exit.",
    )
    return parser


def status_command(args, *, ledger_factory=RunsLedger):
    """Print a progress snapshot: durable cursor position + last recorded ledger run."""
    feed = args.feed
    cursor = _load_cursor(_cursor_path(args.bronze_root, feed))
    if cursor is None:
        print(f"bronze {feed} sweep: no active sweep cursor (idle — not started or complete).")
    else:
        done = cursor["chunk_end"] >= cursor["window_end"]
        print(f"bronze {feed} sweep cursor:")
        print(f"  window     {cursor['window_start']} .. {cursor['window_end']}")
        print(f"  chunk      {cursor['chunk_start']} .. {cursor['chunk_end']}"
              f"{'  (last chunk)' if done else ''}")
        print(f"  page_index {cursor['page_index']}")

    last = ledger_factory().last_run(stage="bronze_sweep", feed=feed)
    if last is None:
        print(f"bronze {feed} sweep: no runs recorded in the ledger yet.")
    else:
        print(f"last recorded run: {last['status']} — pages={last['pages']} "
              f"rows_in={last['rows_in']} rows_written={last['rows_written']} "
              f"ended={last['ended_at']}")
        if last["error"]:
            print(f"  error: {last['error']}")
    return EXIT_OK


def sweep_command(args, *, sweep=run_sweep, ledger_factory=RunsLedger):
    """Run (or resume) the sweep, recording it to the ledger and handling the breaker.

    Returns ``EXIT_OK`` once the window is fully swept, or ``EXIT_RESUMABLE`` if the
    breaker trips (NVD persistently down) — progress is preserved in the durable
    cursor and re-running the same command resumes it.
    """
    since = _parse_dt(args.since)
    end = _parse_dt(args.until) if args.until else None  # None => run_sweep pins "now"
    ledger = ledger_factory()

    logger.info("bronze sweep launch: feed=%s since=%s until=%s root=%s",
                args.feed, since.isoformat(), end.isoformat() if end else "now",
                args.bronze_root)
    try:
        sweep(args.feed, since, end, bronze_root=args.bronze_root, ledger=ledger)
    except CircuitOpen as exc:
        last = ledger.last_run(stage="bronze_sweep", feed=args.feed)
        landed = f" ({last['pages']} pages, {last['rows_written']} rows landed so far)" if last else ""
        print(f"Sweep paused — NVD persistently unavailable{landed}.")
        print(f"  {exc}")
        print("  Progress is preserved in the durable cursor. To resume, re-run the "
              "same command (the cursor picks up where it stopped).")
        return EXIT_RESUMABLE

    last = ledger.last_run(stage="bronze_sweep", feed=args.feed)
    if last is not None:
        print(f"Sweep complete — pages={last['pages']} rows_in={last['rows_in']} "
              f"rows_written={last['rows_written']}. Recorded to the runs ledger.")
    else:
        print("Sweep complete.")
    return EXIT_OK


def main(argv=None, *, sweep_command=sweep_command, status_command=status_command):
    args = build_parser().parse_args(argv)
    configure_logging()

    if args.status:
        return status_command(args)
    if not args.since:
        print("error: --since is required to start or resume a sweep "
              "(or pass --status to check progress).")
        return EXIT_RESUMABLE
    return sweep_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
