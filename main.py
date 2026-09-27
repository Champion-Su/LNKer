"""Backward-compatible entry point for the LNKer 2.x CLI."""

from lnker.cli import main


if __name__ == "__main__":
    raise SystemExit(main())

