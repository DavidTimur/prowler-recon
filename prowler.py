#!/usr/bin/env python3
"""Entry point for the standalone Prowler inventory demo."""
import sys

from recon import main


if __name__ == "__main__":
    args = sys.argv[1:]
    raise SystemExit(main(args[1:] if args[:1] == ["recon"] else args))
