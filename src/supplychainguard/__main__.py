"""Module entrypoint allowing `python -m supplychainguard <command>`."""

import sys
from supplychainguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
