"""Module execution entrypoint (`python -m pr_guardian`)."""

import sys

from pr_guardian.cli import main

if __name__ == "__main__":
    sys.exit(main())
