"""``python -m src.publish`` — publish a versioned serving snapshot (issue 122)."""

from .snapshot import main

if __name__ == "__main__":
    raise SystemExit(main())
