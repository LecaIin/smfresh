"""Project-root bootstrap for standalone scripts.

Scripts live at SMFresh/scripts/*.py, while the package lives at SMFresh/smfresh.
This helper makes imports stable for terminal and PyCharm runs.
"""
from __future__ import annotations

import sys
from pathlib import Path


def add_project_root() -> Path:
    root = Path(__file__).resolve().parents[1]
    root_s = str(root)
    if root_s not in sys.path:
        sys.path.insert(0, root_s)
    return root


ROOT = add_project_root()
