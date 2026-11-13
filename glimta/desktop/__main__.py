"""`python3 -m glimta.desktop`, for running from a source tree.

No console script is declared for this yet - the packaging decision comes after
the measurements this prototype exists to produce.
"""

import sys

from glimta.desktop.main import main

sys.exit(main())
