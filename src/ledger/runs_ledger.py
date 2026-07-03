"""Append-only runs ledger — the queryable history of every stage run (issue 003).

Pipeline state used to be scattered across loose files (``last_run.txt``,
``fetch_state.json``, a sweep cursor, store checkpoints): you could not ask "when did
the last sweep land anything?" or "how has coverage grown?" without grepping disk.
This module records **one row per stage run** into a small DuckDB table so those
freshness and coverage questions become ordinary SQL.

A run is recorded *exactly once*, on both success and failure. The :meth:`RunsLedger.run`
context manager is the ergonomic path: it stamps ``started_at`` on entry, lets the
caller accumulate ``pages``/``rows_in``/``rows_written`` on the yielded handle, and on
exit appends a single row — ``success`` if the block returned, or ``failed`` with the
exception text (resume context) if it raised, before re-raising. A failed row captures
the window and the partial progress, so it agrees with the durable cursor the stage
leaves behind and recovery is informed rather than blind.

The table is append-only: rows are only ever ``INSERT``-ed, never updated or deleted,
so the ledger is an immutable audit trail. The database file is rebuildable history and
is kept out of version control.
"""

import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

import duckdb

from ..config.config import LEDGER_DB
from ..logging_config import get_logger

logger = get_logger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id        TEXT PRIMARY KEY,
    stage         TEXT NOT NULL,
    feed          TEXT,
    window_start  TIMESTAMP,
    window_end    TIMESTAMP,
    pages         BIGINT,
    rows_in       BIGINT,
    rows_written  BIGINT,
    status        TEXT NOT NULL,
    error         TEXT,
    started_at    TIMESTAMP NOT NULL,
    ended_at      TIMESTAMP NOT NULL
);
"""

# Column order used for INSERT and for mapping query rows back into dicts.
_COLUMNS = (
    "run_id", "stage", "feed", "window_start", "window_end", "pages", "rows_in",
    "rows_written", "status", "error", "started_at", "ended_at",
)


def _naive_utc(dt):
    """Normalize a datetime to naive UTC so it round-trips a DuckDB ``TIMESTAMP``.

    Window/timing values flow in as timezone-aware UTC (the sweep works in UTC); a
    bare ``TIMESTAMP`` column is wall-clock, so we convert to UTC and drop the tzinfo,
    keeping the same instant. ``None`` passes through (nullable window columns).
    """
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


class RunHandle:
    """Mutable accumulator yielded by :meth:`RunsLedger.run`.

    The stage updates ``pages``/``rows_in``/``rows_written`` as it makes progress; on
    context exit these become the recorded row, so even a run that fails part-way
    records how far it got.
    """

    def __init__(self, run_id, stage, feed, window_start, window_end, started_at):
        self.run_id = run_id
        self.stage = stage
        self.feed = feed
        self.window_start = window_start
        self.window_end = window_end
        self.started_at = started_at
        self.pages = 0
        self.rows_in = 0
        self.rows_written = 0


class RunsLedger:
    """Append-only ledger of stage runs, backed by a DuckDB table.

    Each method opens, uses, and closes its own connection, so a ledger is safe to
    share across stages without holding a long-lived handle on the file.
    """

    def __init__(self, db_path=LEDGER_DB):
        self.db_path = db_path
        with self._connect() as con:
            con.execute(_SCHEMA)

    # DuckDB holds an exclusive file lock for the lifetime of a connection, and several
    # independent jobs (steady-state cycle, bulk dictionary, enrichment refreshes) may
    # legitimately run at once and each open the ledger briefly. Those opens are
    # milliseconds long, so a lock collision is transient — retry instead of crashing
    # the whole job over a bookkeeping write.
    _LOCK_RETRY_SECS = 15.0
    _LOCK_RETRY_INTERVAL = 0.25

    def _connect(self):
        deadline = time.monotonic() + self._LOCK_RETRY_SECS
        while True:
            try:
                return duckdb.connect(self.db_path)
            except duckdb.IOException:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(self._LOCK_RETRY_INTERVAL)

    def record(self, *, stage, status, started_at, ended_at, feed=None,
               window_start=None, window_end=None, pages=0, rows_in=0,
               rows_written=0, error=None, run_id=None):
        """Append exactly one run row and return its ``run_id`` (never updates)."""
        run_id = run_id or uuid.uuid4().hex
        with self._connect() as con:
            con.execute(
                f"INSERT INTO runs ({', '.join(_COLUMNS)}) VALUES "
                f"({', '.join('?' * len(_COLUMNS))})",
                [
                    run_id, stage, feed, _naive_utc(window_start), _naive_utc(window_end),
                    pages, rows_in, rows_written, status, error,
                    _naive_utc(started_at), _naive_utc(ended_at),
                ],
            )
        logger.info("ledger: recorded %s run %s stage=%s feed=%s pages=%s rows_written=%s",
                    status, run_id, stage, feed, pages, rows_written)
        return run_id

    @contextmanager
    def run(self, *, stage, feed=None, window_start=None, window_end=None):
        """Record a single run around a block of work, on success or failure.

        Yields a :class:`RunHandle` to accumulate counts. On normal exit a ``success``
        row is appended; on exception a ``failed`` row carrying the exception text is
        appended and the exception re-raised. Either way exactly one row lands, with
        ``started_at``/``ended_at`` stamped automatically.
        """
        handle = RunHandle(
            run_id=uuid.uuid4().hex, stage=stage, feed=feed,
            window_start=window_start, window_end=window_end,
            started_at=datetime.now(timezone.utc),
        )
        try:
            yield handle
        except BaseException as exc:
            self.record(
                run_id=handle.run_id, stage=stage, feed=feed,
                window_start=window_start, window_end=window_end,
                pages=handle.pages, rows_in=handle.rows_in,
                rows_written=handle.rows_written, status="failed", error=str(exc),
                started_at=handle.started_at, ended_at=datetime.now(timezone.utc),
            )
            raise
        else:
            self.record(
                run_id=handle.run_id, stage=stage, feed=feed,
                window_start=window_start, window_end=window_end,
                pages=handle.pages, rows_in=handle.rows_in,
                rows_written=handle.rows_written, status="success", error=None,
                started_at=handle.started_at, ended_at=datetime.now(timezone.utc),
            )

    def _rows(self, sql, params=None):
        with self._connect() as con:
            cur = con.execute(sql, params or [])
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def all_runs(self):
        """Every run row, newest first — the full audit trail (for inspection/tests)."""
        return self._rows("SELECT * FROM runs ORDER BY ended_at DESC, run_id")

    def last_run(self, *, stage=None, feed=None):
        """The most recently ended run (optionally filtered), or ``None``.

        Answers the freshness question: "when did the last sweep/backfill run?"
        """
        where, params = [], []
        if stage is not None:
            where.append("stage = ?")
            params.append(stage)
        if feed is not None:
            where.append("feed = ?")
            params.append(feed)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        rows = self._rows(
            f"SELECT * FROM runs{clause} ORDER BY ended_at DESC, run_id LIMIT 1", params
        )
        return rows[0] if rows else None

    def coverage_over_time(self, *, stage=None, feed=None):
        """Rows written per day (optionally filtered), oldest day first.

        Answers the coverage question: how the catalog/dictionary has grown over time.
        Each entry is ``{day, runs, pages, rows_in, rows_written}``.
        """
        where, params = ["status = 'success'"], []
        if stage is not None:
            where.append("stage = ?")
            params.append(stage)
        if feed is not None:
            where.append("feed = ?")
            params.append(feed)
        clause = " WHERE " + " AND ".join(where)
        return self._rows(
            "SELECT CAST(ended_at AS DATE) AS day, COUNT(*) AS runs, "
            "SUM(pages) AS pages, SUM(rows_in) AS rows_in, "
            "SUM(rows_written) AS rows_written "
            f"FROM runs{clause} GROUP BY day ORDER BY day",
            params,
        )
