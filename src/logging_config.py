"""Central logging configuration for the pipeline.

Modules never configure logging themselves; they just grab a logger with
``get_logger(__name__)`` and log. Entry points (``run_pipeline``, the backfill,
the warehouse load) call :func:`configure_logging` once at startup to attach
handlers. This keeps library/test imports side-effect free — without a configured
entry point, loggers stay silent except for the standard last-resort warning.

Two sinks are attached:

* **console** (stderr) at the chosen level (``LOG_LEVEL`` env var, default INFO) —
  what you watch while a run is in progress.
* **rotating file** ``logs/pipeline.log`` at DEBUG — the durable troubleshooting
  trail (every API retry, rate-limit wait, harvest skip, validation failure),
  rotated at 5 MB across 5 backups so it never grows unbounded.
"""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler

from .config.config import LOG_DIR

_LOG_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"
_ROOT = "src"  # package-root logger; all src.* module loggers propagate up to it

_configured = False


def configure_logging(level=None, log_dir=None):
    """Attach console + rotating-file handlers to the package-root logger (once).

    ``level`` controls the console verbosity (defaults to the ``LOG_LEVEL`` env
    var, then INFO); the file always captures DEBUG. Idempotent: repeated calls
    return the same configured logger without stacking duplicate handlers.
    """
    global _configured
    root = logging.getLogger(_ROOT)
    if _configured:
        return root

    level = (level or os.getenv("LOG_LEVEL", "INFO")).upper()
    formatter = logging.Formatter(_LOG_FORMAT, _DATE_FORMAT)

    console = logging.StreamHandler(sys.stderr)
    console.setLevel(level)
    console.setFormatter(formatter)
    root.addHandler(console)

    log_dir = log_dir or LOG_DIR
    os.makedirs(log_dir, exist_ok=True)
    file_handler = RotatingFileHandler(
        os.path.join(log_dir, "pipeline.log"),
        maxBytes=5_000_000,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)

    # The root logger must pass DEBUG records to the file handler; each handler
    # then filters to its own level. Don't propagate to the python root logger.
    root.setLevel(logging.DEBUG)
    root.propagate = False

    _configured = True
    return root


def get_logger(name):
    """Return a module logger (``logging.getLogger``); configuration is separate."""
    return logging.getLogger(name)
