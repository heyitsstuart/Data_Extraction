"""Tests for the strangler cutover / promotion (issue 008)."""

import os

import pytest

from src.migrate.cutover import (
    CutoverBlocked,
    CutoverNotConfirmed,
    LEGACY_STORE_FILES,
    archive_legacy_stores,
    promote,
)


class _Report:
    """Minimal stand-in for a ValidationReport (only ``passed`` matters to the gate)."""

    def __init__(self, passed):
        self.passed = passed


@pytest.fixture
def staged(tmp_path):
    """A processed dir with legacy stores + a built scratch warehouse + a live sentinel."""
    processed = tmp_path / "processed"
    processed.mkdir()
    for name in LEGACY_STORE_FILES:
        (processed / name).write_text(f"data:{name}", encoding="utf-8")
    scratch = tmp_path / "warehouse_scratch.duckdb"
    scratch.write_bytes(b"MIGRATED-WAREHOUSE")
    live = tmp_path / "warehouse.duckdb"
    live.write_bytes(b"OLD-LIVE")
    archive = tmp_path / "archive"
    return {"processed": str(processed), "scratch": str(scratch),
            "live": str(live), "archive": str(archive), "tmp": tmp_path}


def _promote(staged, report, confirm):
    return promote(report, scratch_db_path=staged["scratch"], live_db_path=staged["live"],
                   processed_dir=staged["processed"], archive_dir=staged["archive"],
                   confirm=confirm, clock=lambda: __import__("datetime").datetime(2026, 6, 25))


def test_blocked_when_validation_failed(staged):
    with pytest.raises(CutoverBlocked):
        _promote(staged, _Report(passed=False), confirm=True)
    # Nothing moved or swapped.
    assert (staged["tmp"] / "warehouse.duckdb").read_bytes() == b"OLD-LIVE"
    assert os.path.exists(os.path.join(staged["processed"], "cve_store.json"))


def test_blocked_without_human_confirmation(staged):
    with pytest.raises(CutoverNotConfirmed):
        _promote(staged, _Report(passed=True), confirm=False)
    assert (staged["tmp"] / "warehouse.duckdb").read_bytes() == b"OLD-LIVE"


def test_promotes_and_archives_on_pass(staged):
    result = _promote(staged, _Report(passed=True), confirm=True)

    # AC#4: live warehouse now holds the migrated (scratch) build; scratch consumed.
    assert (staged["tmp"] / "warehouse.duckdb").read_bytes() == b"MIGRATED-WAREHOUSE"
    assert not os.path.exists(staged["scratch"])
    assert result.promoted_to == staged["live"]

    # AC#5: every legacy store is archived (retained, not deleted) and gone from processed.
    assert os.path.isdir(result.archived_to)
    for name in LEGACY_STORE_FILES:
        assert os.path.exists(os.path.join(result.archived_to, name))
        assert not os.path.exists(os.path.join(staged["processed"], name))
    assert len(result.archived_files) == len(LEGACY_STORE_FILES)


def test_archive_is_timestamped_and_retains_content(staged):
    subdir, moved = archive_legacy_stores(
        staged["processed"], staged["archive"],
        clock=lambda: __import__("datetime").datetime(2026, 6, 25, 12, 0, 0),
    )
    assert subdir.endswith("processed-20260625T120000Z")
    assert len(moved) == len(LEGACY_STORE_FILES)
    # Content preserved byte-for-byte in the archive.
    with open(os.path.join(subdir, "cve_store.json"), encoding="utf-8") as f:
        assert f.read() == "data:cve_store.json"


def test_archive_skips_absent_stores(tmp_path):
    processed = tmp_path / "processed"
    processed.mkdir()
    (processed / "cve_store.json").write_text("only-one", encoding="utf-8")
    subdir, moved = archive_legacy_stores(str(processed), str(tmp_path / "archive"))
    assert len(moved) == 1


def test_promote_blocked_when_scratch_missing(staged):
    os.remove(staged["scratch"])
    with pytest.raises(CutoverBlocked):
        _promote(staged, _Report(passed=True), confirm=True)
