"""Loaded by pytest before the tests: puts the repo root on the import path, so `import honeynet` works
with a bare `pytest` (as CI runs it) and not only with `python -m pytest`."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
