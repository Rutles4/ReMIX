"""ReMIX package marker.

The core modules use flat imports (`from policy_net import ...`) so that the
same files can be loaded by the standalone training scripts.  Adding this
directory to ``sys.path`` keeps both package-style and script-style imports
working.
"""

from __future__ import annotations

import sys
from pathlib import Path

_CORE_DIR = Path(__file__).resolve().parent
if str(_CORE_DIR) not in sys.path:
    sys.path.insert(0, str(_CORE_DIR))

__version__ = "1.0.0"
