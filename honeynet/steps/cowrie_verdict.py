"""Step: Cowrie logs -> verdicts and events (runs the team's cowrie/run_cowrie.py).

Input:  --cowrie-dir, every cowrie*.json* log in it (plain or .gz)
Output: <results>/events/cowrie.csv     one row per session, for correlate.py (written after the first stage)
        <results>/verdicts/cowrie.json   summary and verdicts, for summary.py
The verdicts need LogPrecis (transformers) and use AbuseIPDB if ABUSEIPDB_KEY is set in .env. If that part fails,
the events file is kept and the step fails with the reason.
"""
import importlib.util
import logging
import subprocess

from ..config import REPO_ROOT, MissingInput

NAME = "cowrie_verdict"
OWN_STAGES = True     # run_cowrie.py prints [1/4]..[4/4] itself, so the pipeline leaves out its own [1/1] banner
log = logging.getLogger("honeynet")


def _run_cowrie():
    """cowrie/ is not a package: load run_cowrie.py from its file (it adds its own folder to sys.path)."""
    spec = importlib.util.spec_from_file_location("run_cowrie", REPO_ROOT / "cowrie" / "run_cowrie.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(cfg):
    folder = cfg.require("cowrie_dir", "--cowrie-dir")
    rc = _run_cowrie()
    if not rc.find_logs(folder):
        raise MissingInput(f"no cowrie*.json logs in {folder}")
    out = cfg.results_dir / "verdicts"       # the script also keeps a temporary work/ folder here while it runs
    events = cfg.results_dir / "events" / "cowrie.csv"

    try:
        rc.main(folder, out, events)
    except SystemExit as e:          # the script stops with sys.exit("reason") on bad input
        raise MissingInput(str(e)) from None
    except subprocess.CalledProcessError as e:
        raise RuntimeError("Cowrie analysis failed (LogPrecis needs transformers: pip install -r requirements.txt). "
                           f"{events} was still written.") from e
