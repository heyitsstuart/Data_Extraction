"""``python -m src.serve`` — run the snapshot-backed read API with uvicorn (issue 123).

Host/port are env-overridable (``SERVE_API_HOST`` / ``SERVE_API_PORT``); the app reads the
current snapshot under ``SERVE_DIR`` and hot-swaps as it advances. TLS, process supervision,
and scaling are deployment concerns (out of scope).
"""

import os

import uvicorn

from ..logging_config import configure_logging
from .app import create_app


def main():
    configure_logging()
    host = os.getenv("SERVE_API_HOST", "127.0.0.1")
    port = int(os.getenv("SERVE_API_PORT", "8000"))
    uvicorn.run(create_app(), host=host, port=port)


if __name__ == "__main__":
    main()
