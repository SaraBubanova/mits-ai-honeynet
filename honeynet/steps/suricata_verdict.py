"""Step: Suricata eve.json logs -> verdict and events (uses the team's honeynet/tools/suricata.py on all files at once).

Input:  --suricata-dir, every eve*.json in it (plain text; .gz files are reported and skipped)
Output: <results>/verdicts/suricata.json   summary counted in code, plus the model's verdict
        <results>/events/suricata.csv      one row per rule per connection, for correlate.py
The model is the pipeline's (honeynet/llm.py), with the script's prompt. LLM_MODEL_SURICATA_VERDICT,
LLM_BASE_URL_SURICATA_VERDICT etc. set it for this step only. Without a model, or if the call fails, the summary and
events are still written and the verdict holds the reason.
"""
import json
import logging
from datetime import datetime

from .. import llm
from ..config import MissingInput
from ..tools import suricata as sur

NAME = "suricata_verdict"
log = logging.getLogger("honeynet")


def parse_reply(text):
    """The model's JSON. Unparsable text is kept for a reviewer."""
    try:
        return llm.parse_json(text)
    except ValueError:
        return {"parse_error": True, "raw_response": text}


def ask(summary):
    if not llm.configured(NAME):
        log.warning("no LLM configured for %s (LLM_BASE_URL / LLM_API_KEY / LLM_MODEL in .env): "
                    "summary and events only", NAME)
        return {"error": "no LLM configured"}
    try:
        return parse_reply(llm.chat(NAME, sur.SYSTEM_PROMPT, "Suricata summary:\n" + json.dumps(summary, indent=1)))
    except Exception as e:
        log.warning("no model verdict for Suricata (%s: %s); the summary and events are still written",
                    type(e).__name__, str(e)[:120])
        return {"error": f"LLM call failed: {type(e).__name__}: {str(e)[:200]}"}


def run(cfg):
    folder = cfg.require("suricata_dir", "--suricata-dir")
    found = sorted(p for p in folder.rglob("eve*.json*") if p.is_file())
    for p in (p for p in found if p.suffix == ".gz"):
        log.warning("skipped %s: compressed eve files are not read, unzip it first", p.name)
    files = [p for p in found if p.suffix != ".gz"]
    if not files:
        raise MissingInput(f"no eve*.json files in {folder}")

    agg, lines, bad = sur.Aggregator(), 0, 0
    for path in files:
        log.info("reading %s", path.name)
        n, b = sur.stream_alerts(str(path), agg)
        lines, bad = lines + n, bad + b
    summary = sur.build_summary(agg, lines, bad, str(folder))
    summary["source_files"] = [p.name for p in files]

    events = cfg.results_dir / "events" / "suricata.csv"
    log.info("wrote %d events to %s", sur.write_events(agg, str(events)), events)

    out = cfg.results_dir / "verdicts" / "suricata.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"generated_at": datetime.now().isoformat(), "model": llm.model_for(NAME) or "none",
                               "summary": summary, "verdict": ask(summary)}, indent=2, default=str))
    log.info("%d alerts from %d file(s) -> %s", agg.total_alerts, len(files), out)
