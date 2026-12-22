"""Allow running with `python -m pubcheck`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
