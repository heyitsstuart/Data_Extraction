"""``python -m src.silver`` — union the legacy JSON stores into silver (issue 006)."""

from .legacy_union import main

if __name__ == "__main__":
    raise SystemExit(main())
