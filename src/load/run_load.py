import os

import duckdb

from ..config.config import OUTPUT_DIR

_SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")
DATA_DIR = os.path.dirname(OUTPUT_DIR)
DEFAULT_DB_PATH = os.path.join(DATA_DIR, "warehouse.duckdb")

# Tables built by schema.sql, in no particular order — used for the row-count summary.
TABLES = [
    "dim_date",
    "dim_product",
    "bridge_cve_product",
    "bridge_cve_cwe",
    "dim_cwe",
    "fact_cve",
]


def _render_schema(store_dir):
    """Read schema.sql and substitute the store directory (forward slashes for DuckDB)."""
    with open(_SCHEMA_PATH, encoding="utf-8") as f:
        sql = f.read()
    return sql.replace("{{STORE_DIR}}", store_dir.replace("\\", "/"))


def _split_statements(sql):
    """Strip line comments and split the script into individual statements.

    Safe because none of the SQL string literals contain ``--`` or ``;``.
    """
    no_comments = "\n".join(line.split("--", 1)[0] for line in sql.splitlines())
    return [stmt.strip() for stmt in no_comments.split(";") if stmt.strip()]


def load_warehouse(con, store_dir=OUTPUT_DIR):
    """Rebuild the full star schema in ``con`` from the JSON stores in ``store_dir``.

    Every statement runs inside a single transaction: on any failure the prior
    warehouse is left untouched. Returns a dict of table name -> row count.
    """
    statements = _split_statements(_render_schema(store_dir))
    con.execute("BEGIN TRANSACTION")
    try:
        for stmt in statements:
            con.execute(stmt)
    except Exception:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")
    return {t: con.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES}


def run(store_dir=OUTPUT_DIR, db_path=DEFAULT_DB_PATH):
    """Connect to the on-disk warehouse and rebuild it. Returns table row counts."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    con = duckdb.connect(db_path)
    try:
        return load_warehouse(con, store_dir)
    finally:
        con.close()
