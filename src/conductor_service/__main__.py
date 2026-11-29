"""The program entry of `python -m conductor_service`."""

import sys

from conductor_service.cli import main

if __name__ == "__main__":
    sys.exit(main())
