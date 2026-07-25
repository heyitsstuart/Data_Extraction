"""The build id that puts the serving code into the cache validator (issue 171).

The API's validator was the snapshot id alone, which is only *half* the function that
produces a response body: the other half is the code that renders the snapshot. Change an
endpoint's SELECT list, restart without republishing, and every client holding the old
ETag got a ``304`` with an empty body until the next ``python -m src.publish``.

These tests pin the missing half directly against :func:`source_fingerprint` over a temp
source tree, where a module can actually be rewritten mid-test — the thing the HTTP-seam
tests in ``test_serve_app`` cannot do to the repo's own ``src/``.
"""

import os

import pytest

from src.serve.build_id import app_build_id, source_fingerprint


@pytest.fixture
def source(tmp_path):
    """A source tree the test can edit, standing in for ``src/``."""
    (tmp_path / "app.py").write_text("SELECT = 'id, severity'\n")
    (tmp_path / "serve").mkdir()
    (tmp_path / "serve" / "catalog.py").write_text("LIMIT = 50\n")
    return tmp_path


def test_editing_a_module_rotates_the_fingerprint(source):
    """The defect in #171: a serve-code change has to move the validator."""
    before = source_fingerprint(str(source))
    (source / "serve" / "catalog.py").write_text("LIMIT = 100\n")
    assert source_fingerprint(str(source)) != before


def test_rewriting_a_module_with_the_same_bytes_keeps_the_fingerprint(source):
    """Steady-state revalidation must stay cheap: only a real code change may rotate it.

    A deploy or a fresh ``git clone`` rewrites every mtime, and validating on that (as
    Starlette's default file ETag does) would rotate the id — and re-send every response
    body — for source that did not change.
    """
    before = source_fingerprint(str(source))
    (source / "serve" / "catalog.py").write_text("LIMIT = 50\n")
    os.utime(source / "serve" / "catalog.py", (10**9, 10**9))
    assert source_fingerprint(str(source)) == before


def test_non_python_assets_are_left_out_of_the_fingerprint(source):
    """The dashboards' own bytes are validated on their content (#162), not here.

    Folding them in would rotate every API validator when only a stylesheet moved, and put
    a hash of 35 MB of vendored wasm on the startup path for it.
    """
    before = source_fingerprint(str(source))
    (source / "serve" / "style.css").write_text("body { color: blue; }")
    assert source_fingerprint(str(source)) == before


def test_the_running_build_id_is_a_short_stable_token():
    """What actually goes in the header: short, non-empty, and the same on every call."""
    build_id = app_build_id()
    assert build_id
    assert len(build_id) <= 16
    assert build_id == app_build_id()
