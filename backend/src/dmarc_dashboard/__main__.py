"""``python -m dmarc_dashboard [COMMAND]``: serve the web application, or run another command.

The commands are in :mod:`dmarc_dashboard.cli`.
"""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
