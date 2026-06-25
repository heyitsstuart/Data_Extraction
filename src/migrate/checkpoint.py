"""Read the pipeline checkpoint — the migration's validation oracle (issue 008).

After every successful save the legacy pipeline writes ``data/processed/checkpoint.json``
with the authoritative record counts of the JSON stores::

    {"lastUpdatedAt": "...", "totalCVEs": N, "totalCPEs": N, "totalCVSS": N}

These three totals are the equivalence gate the migrated warehouse must reproduce before
cutover (see :mod:`src.migrate.validate`). This module just reads them into a typed,
immutable :class:`Checkpoint` so the harness never hand-parses JSON.
"""

import json
import os
from dataclasses import dataclass

from ..config.config import OUTPUT_DIR

CHECKPOINT_FILENAME = "checkpoint.json"


@dataclass(frozen=True)
class Checkpoint:
    """The pipeline checkpoint's authoritative store totals (the validation oracle)."""

    total_cves: int
    total_cpes: int
    total_cvss: int
    last_updated_at: str | None = None

    @classmethod
    def from_dict(cls, data):
        """Build from the raw ``checkpoint.json`` mapping (its camelCase keys)."""
        try:
            return cls(
                total_cves=int(data["totalCVEs"]),
                total_cpes=int(data["totalCPEs"]),
                total_cvss=int(data["totalCVSS"]),
                last_updated_at=data.get("lastUpdatedAt"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"malformed checkpoint: {exc}") from exc


def checkpoint_path(processed_dir=OUTPUT_DIR):
    """Path to the checkpoint file under the processed (JSON-store) directory."""
    return os.path.join(processed_dir, CHECKPOINT_FILENAME)


def read_checkpoint(processed_dir=OUTPUT_DIR):
    """Read and parse the checkpoint, or raise ``FileNotFoundError`` / ``ValueError``."""
    path = checkpoint_path(processed_dir)
    if not os.path.exists(path):
        raise FileNotFoundError(f"no checkpoint at {path}")
    with open(path, encoding="utf-8") as f:
        return Checkpoint.from_dict(json.load(f))
