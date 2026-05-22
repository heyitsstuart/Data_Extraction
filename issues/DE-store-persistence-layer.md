# RFC: Extract `CVEStore` — a Deep Persistence Layer for CVE/CPE Stores

**Branch:** `DE-52-extract-cve-store`
**Labels:** refactor, architecture, testability

---

## Problem

Three public functions in `src/pipeline/run_pipeline.py` each implement the same
load → mutate → write → checkpoint cycle, but with silent inconsistencies:

| Function | Strips legacy `cpes`? | Calls `_validate_output`? | Compares timestamps inline? |
|---|---|---|---|
| `run_pipeline` | ✅ | ✅ | ✅ (duplicated from `merger.py`) |
| `append_new_cve_to_stores` | ❌ | ❌ | ❌ |
| `replace_modified_cve` | ❌ | ❌ | ✅ (duplicated again) |

Every function manually orchestrates:

```python
cve_records = _load_store(os.path.join(OUTPUT_DIR, "cve_store.json"))
cpe_records = _load_store(os.path.join(OUTPUT_DIR, "cpe_store.json"))
# ...20-30 lines of mutation...
_write_stores_atomic(cve_records, cpe_records)
_update_checkpoint(cve_records, cpe_records)
```

The timestamp-comparison logic (`last_modified or published` fallback) is
duplicated inline in two places and also exists as tested helpers in
`src/transform/merger.py` — which `run_pipeline.py` never calls.

Testing today requires monkey-patching a module-level constant:

```python
pipeline.OUTPUT_DIR = temp_data_dir   # in every test setup
```

Any new pipeline operation (bulk delete, migration, audit export) would require
copy-pasting the load/write pattern a fourth time.

---

## Proposed Solution

Extract a `CVEStore` class in a new module `src/store/cve_store.py`.

### Interface

```python
# src/store/cve_store.py

from typing import Protocol, runtime_checkable

CVERecord = dict   # {"cve_id", "description", "published"}
CPERecord = dict   # {"cve_id", "part", "vendor", "product", ...}

@runtime_checkable
class StoreBackend(Protocol):
    def load_cves(self) -> list[CVERecord]: ...
    def load_cpes(self) -> list[CPERecord]: ...
    def save(
        self,
        cves: list[CVERecord],
        cpes: list[CPERecord],
        *,
        timestamp: str,
    ) -> None: ...


class CVEStore:
    def __init__(self, backend: StoreBackend) -> None: ...

    def append(
        self,
        cve_record: CVERecord,
        cpe_records: list[CPERecord],
    ) -> tuple[list[CVERecord], list[CPERecord]]:
        """Insert new CVE+CPEs. Raises ValueError if cve_id already exists."""

    def replace(
        self,
        cve_record: CVERecord,
        cpe_records: list[CPERecord],
    ) -> tuple[list[CVERecord], list[CPERecord]]:
        """Replace existing CVE+CPEs if strictly newer. Falls through to append
        if unknown. No-op (no write) if existing timestamp >= incoming."""

    def bulk_update(
        self,
        records: list[tuple[CVERecord, list[CPERecord]]],
    ) -> tuple[list[CVERecord], list[CPERecord]]:
        """Apply a batch: one load + one save regardless of batch size.
        Appends unknowns, replaces knowns when strictly newer."""
```

### Backends

```python
# src/store/backends.py

class FilesystemBackend:
    """Production backend. All os.path / json.dump calls live here."""
    def __init__(self, directory: str) -> None: ...

class InMemoryBackend:
    """Test double. No filesystem, no temp paths, no monkeypatching."""
    def __init__(
        self,
        cves: list[CVERecord] | None = None,
        cpes: list[CPERecord] | None = None,
    ) -> None: ...
    saved_calls: list[dict]   # inspect in assertions
```

### What the store hides

| Concern | Today | After |
|---|---|---|
| `_load_store` with empty/corrupt-file recovery | called manually, 3×  | `FilesystemBackend.load_*` |
| Legacy `cpes` strip (`rec.pop("cpes", None)`) | only in `run_pipeline` | `FilesystemBackend.load_cves` (runs on every load) |
| In-memory index (`{cve_id: idx}` dict) | rebuilt inline each call | built once per `bulk_update` |
| Timestamp comparison (`last_modified or published` fallback) | duplicated inline 2× | single `_is_newer` private method, using `merger._compare_timestamps` |
| CPE eviction (`[c for c in cpe_records if c.get("cve_id") != cve_id]`) | inline in 2 functions | inside `replace` |
| Atomic write (`.tmp` + `os.replace` for both files) | `_write_stores_atomic`, called 3× | `FilesystemBackend.save` |
| Checkpoint (`checkpoint.json` path + format) | `_update_checkpoint`, called 3× | `FilesystemBackend.save` |
| UTC timestamp source | `datetime.utcnow()` spread across callers | injectable `clock` param on `FilesystemBackend.__init__` |

### What callers keep

Callers still own **transformation** — they call `_build_cpe_records(cve, cve_id)`
to produce CPEs before handing `(cve_record, cpe_records)` to the store.
This keeps persistence and transformation as separate concerns.

### Callers after refactor

```python
# run_pipeline
store = CVEStore(FilesystemBackend(OUTPUT_DIR))
incoming = merge_cve_records(published_cves + modified_cves)
batch = [(
    {"cve_id": cve["cve_id"], "description": cve["description"],
     "published": cve["published"]},
    _build_cpe_records(cve, cve["cve_id"]),
) for cve in incoming]
store.bulk_update(batch)

# append_new_cve_to_stores
cve_id = new_cve["cve_id"]
store.append(
    {"cve_id": cve_id, "description": new_cve["description"],
     "published": new_cve["published"]},
    _build_cpe_records(new_cve, cve_id),
)

# replace_modified_cve
cve_id = new_cve["cve_id"]
store.replace(
    {"cve_id": cve_id, "description": new_cve["description"],
     "published": new_cve["published"]},
    _build_cpe_records(new_cve, cve_id),
)
# replace_modified_cve may now be deleted — store.replace subsumes it entirely.
```

### Tests after refactor

```python
# tests/test_cve_store.py  — no filesystem, no monkeypatching

from src.store.backends import InMemoryBackend
from src.store.cve_store import CVEStore

@pytest.fixture
def store():
    backend = InMemoryBackend(
        cves=[{"cve_id": "CVE-2023-1234", "description": "x",
               "published": "2023-01-01T00:00:00Z"}],
        cpes=[{"cve_id": "CVE-2023-1234", "part": "APPLICATION",
               "vendor": "microsoft", ...}],
    )
    return CVEStore(backend), backend

def test_append_new_cve(store):
    s, backend = store
    s.append({"cve_id": "CVE-2024-0001", ...}, [...])
    cves, _ = backend.load_cves(), None  # or inspect backend directly
    assert len(backend.saved_calls) == 1

def test_append_duplicate_raises(store):
    s, _ = store
    with pytest.raises(ValueError, match="already exists"):
        s.append({"cve_id": "CVE-2023-1234", ...}, [])

def test_replace_older_is_noop(store):
    s, backend = store
    stale = {"cve_id": "CVE-2023-1234", "last_modified": "2020-01-01T00:00:00Z", ...}
    s.replace(stale, [])
    assert len(backend.saved_calls) == 0   # no write when record is not newer

def test_bulk_update_single_load_save(store):
    s, backend = store
    s.bulk_update([
        ({"cve_id": "CVE-2023-1234", "last_modified": "2025-01-01T00:00:00Z", ...}, [...]),
        ({"cve_id": "CVE-2024-9999", ...}, [...]),
    ])
    assert len(backend.saved_calls) == 1   # one save, not N
```

---

## Files Affected

| Action | File |
|---|---|
| **New** | `src/store/__init__.py` |
| **New** | `src/store/cve_store.py` |
| **New** | `src/store/backends.py` |
| **New** | `tests/test_cve_store.py` |
| **Simplify** | `src/pipeline/run_pipeline.py` — remove `_load_store`, `_write_stores_atomic`, `_update_checkpoint`; simplify all three public functions |
| **Delete** | `replace_modified_cve` (absorbed by `store.replace`) — or keep as a one-line shim for backwards-compat |
| **Delete** | Dead code in `src/extract/cve_api.py` lines 150–209 (duplicate implementations of `merge_cve_records`, `extract_cpes`, `normalize_cpe_string`) |

---

## Why Not the Alternatives

**Design 1 (minimal — `upsert` + `append`):** `upsert` silently swallows the
"new vs. modified" distinction. The operation names don't match the pipeline's
domain language. Chosen against.

**Design 2 (flexible — `load` / `save` / hooks):** Callers still own
load→mutate→save, so the three functions still duplicate mutation patterns.
It's the shallowest deepening. Hooks are premature for one validation concern.
Chosen against as the primary design; the `StoreBackend` Protocol from this
design is incorporated into the hybrid.

---

## Dependency Category

**Cross-boundary** (wraps filesystem I/O). The `StoreBackend` Protocol is the
seam that makes callers independent of the filesystem in tests.

---

## Acceptance Criteria

- [ ] `src/store/cve_store.py` and `src/store/backends.py` exist with the interface above
- [ ] `CVEStore.append` raises `ValueError` on duplicate `cve_id`
- [ ] `CVEStore.replace` is a no-op (no disk write) when the incoming timestamp is not strictly newer
- [ ] `CVEStore.bulk_update` calls `backend.save` exactly once regardless of batch size
- [ ] `FilesystemBackend.load_cves` strips the legacy `cpes` field on every load
- [ ] `FilesystemBackend.save` writes both files atomically before writing the checkpoint
- [ ] `InMemoryBackend.saved_calls` records every save invocation (for test assertions)
- [ ] `run_pipeline`, `append_new_cve_to_stores` simplified to no longer contain load/write boilerplate
- [ ] `_load_store`, `_write_stores_atomic`, `_update_checkpoint` removed from `run_pipeline.py`
- [ ] All existing tests pass without `pipeline.OUTPUT_DIR = temp_data_dir` patching
- [ ] New tests in `tests/test_cve_store.py` cover all four acceptance criteria above using `InMemoryBackend`
