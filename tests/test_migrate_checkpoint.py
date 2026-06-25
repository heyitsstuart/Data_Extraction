"""Tests for the pipeline checkpoint reader (issue 008)."""

import json

import pytest

from src.migrate.checkpoint import Checkpoint, checkpoint_path, read_checkpoint


def _write(dirpath, data):
    dirpath.mkdir(parents=True, exist_ok=True)
    (dirpath / "checkpoint.json").write_text(json.dumps(data), encoding="utf-8")


def test_reads_totals_and_timestamp(tmp_path):
    processed = tmp_path / "processed"
    _write(processed, {"lastUpdatedAt": "2026-06-21T16:45:38+00:00",
                       "totalCVEs": 342061, "totalCPEs": 2446910, "totalCVSS": 559033})
    cp = read_checkpoint(str(processed))
    assert cp == Checkpoint(342061, 2446910, 559033, "2026-06-21T16:45:38+00:00")


def test_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_checkpoint(str(tmp_path / "processed"))


def test_malformed_checkpoint_raises(tmp_path):
    processed = tmp_path / "processed"
    _write(processed, {"totalCVEs": 1})  # missing CPE/CVSS totals
    with pytest.raises(ValueError):
        read_checkpoint(str(processed))


def test_checkpoint_path_under_processed_dir(tmp_path):
    assert checkpoint_path(str(tmp_path)).endswith("checkpoint.json")
