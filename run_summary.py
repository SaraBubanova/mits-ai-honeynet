from pathlib import Path
from types import SimpleNamespace

from honeynet.steps.summary import run

run(SimpleNamespace(results_dir=Path("honeynet/results")))