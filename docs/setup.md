# Environment setup

This guide gets a **first-time runner** from a fresh clone to a working pipeline and
warehouse. For *why* the system is shaped the way it is, see
[`architecture.md`](architecture.md); for day-to-day commands and recovery, see
[`operations.md`](operations.md).

---

## 1. Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| **Python** | **3.14+** | Pinned in `.python-version`; enforced by `pyproject.toml` (`requires-python >=3.14`). |
| **uv** | recent | The project is managed with [uv](https://docs.astral.sh/uv/) (`uv.lock` is committed). It creates the virtualenv and installs the locked dependencies. |
| **NVD API key** | optional but **strongly recommended** | Without a key NVD rate-limits aggressively (~5 req/30s vs ~50 req/30s with one). Free, instant: <https://nvd.nist.gov/developers/request-an-api-key>. |
| Disk | a few GB free | Bronze/silver/warehouse are large once bootstrapped (hundreds of MB each) and live under `data/` (git-ignored). |

Runtime dependencies (installed for you by uv): `duckdb`, `fastapi`, `jsonschema`,
`python-dotenv`, `requests`, `uvicorn`. Dev: `pytest`, `httpx`. The console's JavaScript unit
tests additionally need **Node.js** (`node --test tests/js/*.test.mjs`); without it, the
pytest wrapper for them is skipped.

---

## 2. Install

From the project root:

```bash
# Create the virtualenv and install exactly the locked dependencies
uv sync

# (Optional) include dev dependencies for running the test suite
uv sync --group dev
```

`uv sync` reads `pyproject.toml` + `uv.lock` and provisions `.venv/`. Prefix commands with
`uv run` (e.g. `uv run python -m src.pipeline`) or activate the venv
(`.venv\Scripts\activate` on Windows PowerShell, `source .venv/bin/activate` elsewhere) and
call `python` directly. The command examples in these docs use bare `python -m …`; prepend
`uv run` if you have not activated the venv.

---

## 3. Configure `.env`

Create a `.env` file at the project root (it is git-ignored). The pipeline loads it
automatically via `python-dotenv`. The minimal useful config:

```ini
NVD_API_KEY=your-key-here
```

That is genuinely all most runners need — every other setting has a sensible default. The
full set of tunables (and their defaults) is documented in
[`../CONTEXT.md` → Environment Variables](../CONTEXT.md#environment-variables); the ones worth
knowing on day one:

| Variable | Default | When you'd change it |
|----------|---------|----------------------|
| `NVD_API_KEY` | _(empty)_ | Always set it — the same key works for both the CVE and CPE endpoints. |
| `NVD_API_URL` | NVD CVE v2.0 endpoint | Only to point at a mirror/proxy. |
| `NVD_MAX_ATTEMPTS` | `8` | Raise on a very flaky network; lower to fail faster in dev. |
| `NVD_TIMEOUT` | `90` | Per-request read timeout (seconds). |
| `PIPELINE_CHUNK_DAYS` | `30` | Max width of each fetch date-chunk (≤120, NVD's cap). |
| `LOG_LEVEL` | `INFO` | Set `DEBUG` for verbose console output. |

> ### Security: treat the API key as a secret
> `.env` is git-ignored (see `.gitignore`) — **keep it that way; never commit it.** If a key
> is ever pasted into a commit, a shared channel, or a screenshot, **rotate it** at the NVD
> portal — the value is exposed regardless of later deletion. Each runner should use their own
> key.

> ### A note on stale `.env` keys
> Older `.env` files in this project carried `OUTPUT_DIR` and `LAST_RUN_FILE` entries. These
> are **not read** by the current code — `src/config/config.py` resolves those paths from the
> repo root itself (`data/processed`, `data/last_run.txt`). You can delete those lines; only
> the `NVD_*` / `PIPELINE_*` / `LOG_LEVEL` variables have any effect.

---

## 4. First run

The repo ships **without** the large data artifacts (bronze/silver/warehouse are git-ignored
and rebuildable). How you bootstrap depends on what's already on your disk:

### Case A — you already have a populated `data/` (e.g. handed over post-migration)

Just run the steady-state cycle; it sweeps `[last_run, now]` and rebuilds gold:

```bash
python -m src.pipeline
```

### Case B — a fresh machine with empty `data/`

`last_run.txt` controls the window start. On a clean checkout, run a normal cycle and it will
fetch from the configured start forward. Because every tier is idempotent and resumable, you
can interrupt and re-run freely (see [`operations.md`](operations.md) for windowing and
backfill). A first bootstrap over a wide window will take a while and is rate-limited by NVD —
let it run, and if it pauses (exit 2) just run it again to resume.

A run prints a one-line summary and records each stage to the runs ledger. It writes:

- `data/bronze/…` — raw NVD pages (immutable)
- `data/silver/…` — typed Parquet
- `data/warehouse.duckdb` — the gold star + marts
- `data/last_run.txt` — advanced only after gold rebuilds

### Populate CPE titles (optional, separate, ongoing)

Product titles/deprecation are enriched by a **separate** rate-limited job (deliberately off
the ingest path):

```bash
python -m src.silver.harvest_dictionary        # works through all remaining names, resumable
```

It is safe to interrupt/re-run, and the warehouse works fine before it completes (un-harvested
products simply show `NULL` titles).

---

## 5. Verify it worked

Query the warehouse directly with DuckDB:

```bash
python -c "import duckdb; con=duckdb.connect('data/warehouse.duckdb'); print(con.sql('SELECT count(*) AS cves FROM cve_fact'))"
```

Or check freshness/coverage from the runs ledger:

```bash
python -c "from src.ledger.runs_ledger import RunsLedger; r=RunsLedger(); print(r.last_run(stage='gold_load'))"
```

Example analytical queries are in
[`../CONTEXT.md` → Example queries](../CONTEXT.md#example-queries), and the warehouse shape is
in the [star-schema ERD](warehouse_erd.svg) (see [`architecture.md` → Diagrams](architecture.md#diagrams)).

---

## 6. Run the tests

```bash
python -m pytest
```

Tests never touch the real `data/processed/` directory or `data/warehouse.duckdb`: store
tests use an in-memory backend, filesystem tests use `tmp_path`, and the warehouse loader
tests build the star + marts in an in-memory DuckDB from tiny fixtures. So the suite is safe
to run on a populated working tree.

---

## 7. Logs — your first stop when something misbehaves

All entry points configure logging via `src/logging_config.py`:

- **Console** — human-readable, `INFO` (override with `LOG_LEVEL`).
- **`logs/pipeline.log`** — full `DEBUG` trail, rotating (5 MB × 5 backups, git-ignored). It
  captures every NVD retry, rate-limit wait, connection reset/timeout, phase boundary, and
  harvest checkpoint. When a run misbehaves, read this first — then see
  [`operations.md`](operations.md) for the failure-mode catalog and recovery steps.
