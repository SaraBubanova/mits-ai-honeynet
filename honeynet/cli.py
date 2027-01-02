"""Terminal commands.

    python -m honeynet run suricata      one source, all its steps
    python -m honeynet run all           everything, then summary and report
    python -m honeynet step <name>       one step only, for debugging

Input folders are given as options, e.g.
    python -m honeynet run all --pcap-dir /Volumes/Drive --cowrie-dir logs/cowrie --suricata-dir logs/eve

"run all" runs the three sources side by side, each in its own process, with every output
line tagged [pcap], [cowrie] or [suricata]. summary, visualiser and pdf run after all three.

A step is a module in honeynet/steps/ with a run(cfg) function. A step is skipped
with a warning if it has no run() yet, raises NotImplementedError, or needs an input
folder that was not given. Any other error stops the run.
"""
import argparse
import importlib
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from .config import DEFAULT_RESULTS_DIR, MissingInput, RunConfig

log = logging.getLogger("honeynet")

# Order matters: later steps read what earlier ones wrote.
SOURCES = {
    "suricata": ["suricata_verdict"],
    "cowrie": ["cowrie_verdict"],
    "pcap": ["pcap_split", "pcap_flows", "pcap_enrich", "pcap_cluster", "pcap_actors", "pcap_verdict"],
}
AFTER_SOURCES = ["summary", "visualiser", "pdf"]
ALL_STEPS = [s for steps in SOURCES.values() for s in steps] + AFTER_SOURCES


def run_step(name, cfg):
    """Run one step. Returns 'ran' or 'skipped'."""
    module = importlib.import_module(f"honeynet.steps.{name}")
    if os.environ.get("HONEYNET_STEP_DELAY"):   # testing only: makes empty stubs take time
        time.sleep(float(os.environ["HONEYNET_STEP_DELAY"]))
    run = getattr(module, "run", None)
    if run is None:
        log.warning("SKIPPED %s: not implemented yet", name)
        return "skipped"
    try:
        run(cfg)
    except NotImplementedError:
        log.warning("SKIPPED %s: not implemented yet", name)
        return "skipped"
    except MissingInput as e:
        log.warning("SKIPPED %s: %s", name, e)
        return "skipped"
    return "ran"


def _duration(seconds):
    minutes, secs = divmod(round(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes:02d}m {secs:02d}s"
    return f"{minutes}m {secs:02d}s" if minutes else f"{seconds:.1f}s"


def own_stages(name):
    """True if the step prints its own '=== [n/m] stage ===' headers (OWN_STAGES = True in its module)."""
    return bool(getattr(importlib.import_module(f"honeynet.steps.{name}"), "OWN_STAGES", False))


def run_steps(names, cfg):
    results = {}
    timings = {}
    started = time.perf_counter()
    for i, name in enumerate(names, 1):
        # a lone step that numbers its own stages gets no [1/1] banner, so the window shows only one counter
        if not (len(names) == 1 and own_stages(name)):
            log.info("=== [%d/%d] %s ===", i, len(names), name)
        t0 = time.perf_counter()
        try:
            results[name] = run_step(name, cfg)
        except Exception:
            timings[name] = time.perf_counter() - t0
            log.exception("FAILED %s after %s, stopping", name, _duration(timings[name]))
            return results, False
        timings[name] = time.perf_counter() - t0
        log.info("%s %s in %s", name, "finished" if results[name] == "ran" else "skipped", _duration(timings[name]))
    if len(names) > 1:
        log.info("Timing: %s (total %s)", ", ".join(f"{n} {_duration(t)}" for n, t in timings.items()),
                 _duration(time.perf_counter() - started))
    ran = [n for n, r in results.items() if r == "ran"]
    skipped = [n for n, r in results.items() if r == "skipped"]
    log.info("Done: %d ran, %d skipped%s", len(ran), len(skipped),
             f" ({', '.join(skipped)})" if skipped else "")
    return results, True


_print_lock = threading.Lock()


def _pump(source, proc):
    """Copy a child's output to ours, one tagged line at a time, then say how it ended."""
    for line in proc.stdout:
        with _print_lock:
            sys.stdout.write(f"[{source}] {line}")
            sys.stdout.flush()
    code = proc.wait()
    with _print_lock:
        log.info("%s chain finished (%s)", source, "ok" if code == 0 else f"FAILED, exit code {code}")


def run_sources_in_parallel(cfg):
    """Run each source's steps in its own process. Returns {source: exit code}."""
    procs, pumps = {}, []
    for source in SOURCES:
        cmd = [sys.executable, "-u", "-m", "honeynet", "run", source, "--results-dir", str(cfg.results_dir)]
        for option, value in (("--pcap-dir", cfg.pcap_dir), ("--cowrie-dir", cfg.cowrie_dir),
                              ("--suricata-dir", cfg.suricata_dir)):
            if value:
                cmd += [option, str(value)]
        procs[source] = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         text=True, bufsize=1)
        t = threading.Thread(target=_pump, args=(source, procs[source]), daemon=True)
        t.start()
        pumps.append(t)
    for t in pumps:
        t.join()
    return {source: proc.returncode for source, proc in procs.items()}


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s", stream=sys.stdout)
    ap = argparse.ArgumentParser(prog="honeynet")
    inputs = argparse.ArgumentParser(add_help=False)
    inputs.add_argument("--pcap-dir", type=Path, help="folder with raw .pcap captures")
    inputs.add_argument("--cowrie-dir", type=Path, help="folder with cowrie*.json* logs")
    inputs.add_argument("--suricata-dir", type=Path, help="folder with eve*.json* logs")
    inputs.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR, help="where outputs are written")
    sub = ap.add_subparsers(dest="command", required=True)
    p_run = sub.add_parser("run", parents=[inputs], help="run a source's steps, or everything")
    p_run.add_argument("target", choices=[*SOURCES, "all"])
    p_step = sub.add_parser("step", parents=[inputs], help="run one step")
    p_step.add_argument("name", choices=ALL_STEPS)
    p_check = sub.add_parser("check-llm", help="test the LLM settings in .env with one small request")
    p_check.add_argument("--step", default="pcap_verdict", choices=ALL_STEPS,
                         help="test the settings this step uses (its _<STEP> overrides included)")
    args = ap.parse_args(argv)

    if args.command == "check-llm":
        from . import llm
        sys.exit(0 if llm.check(args.step) else 1)

    cfg = RunConfig(pcap_dir=args.pcap_dir, cowrie_dir=args.cowrie_dir,
                    suricata_dir=args.suricata_dir, results_dir=args.results_dir)

    if args.command == "run" and args.target == "all":
        codes = run_sources_in_parallel(cfg)
        failed = [s for s, c in codes.items() if c != 0]
        if failed:
            log.warning("%s failed. The steps below run on incomplete data.", ", ".join(failed))
        _, ok = run_steps(AFTER_SOURCES, cfg)
        sys.exit(0 if ok and not failed else 1)

    names = [args.name] if args.command == "step" else SOURCES[args.target]
    _, ok = run_steps(names, cfg)
    sys.exit(0 if ok else 1)
