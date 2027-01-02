"""All verdicts + maritime patterns -> one combined summary (model call).

Verdict and counts are computed in code. The model only writes the text.
Input:  <results>/verdicts/cowrie.json, suricata.json and pcap.json
        (if verdicts/cowrie.json is missing: any cowrie.json under <results>/, as older runs wrote it elsewhere)
Pcap judges flow clusters, not IPs, so those are listed separately under "pcap_clusters".
Output: <results>/summary.json   (contains IPs, never commit it)
Needs combine_verdicts.py in the same folder. The text comes from the pipeline's model (honeynet/llm.py);
LLM_MODEL_SUMMARY, LLM_BASE_URL_SUMMARY etc. set it for this step only. Without a model the summary has no text.
"""
import csv
import json
from datetime import UTC, datetime

from .. import llm
from ..config import MissingInput
from .combine_verdicts import (
  SEVERITY,
  VERDICT,
  load,
  merge,
  overall_verdict,
  parse_time,
  rank,
)

NAME = "summary"

PROMPT = """You are a SOC analyst summarising a maritime honeypot (fake SeaTel VSAT web UI,
SSH and Telnet). All traffic to it is unsolicited. Use only the numbers given, and do not
change the verdict. Each count covers all IPs: never say one count is part of another. Reply only with JSON:
{"executive_summary": "<2-4 sentences>", "key_findings": ["..."], "recommended_actions": ["..."]}"""


def load_actors(results):
  """pcap_actors.csv: one row per cluster and source IP."""
  path = results / "verdicts" / "pcap_actors.csv"
  if not path.is_file():
    return []
  print(f"reading {path}")
  with open(path, newline="", encoding="utf-8") as f:
    return list(csv.DictReader(f))


def same_period(clusters, merged):
  """False only if both sides have times and they do not overlap at all."""
  def span(entries):
    first = [parse_time(e["first_seen"]) for e in entries if e.get("first_seen")]
    last = [parse_time(e["last_seen"]) for e in entries if e.get("last_seen")]
    return (min(first), max(last)) if first and last else None
  a, b = span(clusters), span(merged)
  return not (a and b) or (a[0] <= b[1] and b[0] <= a[1])


def add_pcap(clusters, merged, overall, actors):
  """Add the pcap flow clusters to the result. They are never counted as IPs."""
  reviewed = [c for c in clusters if c.get("model") != "none"]
  flagged = [c for c in reviewed
             if c.get("verdict") in ("suspicious", "malicious") or rank(SEVERITY, c.get("severity")) >= 1]
  if any(c.get("verdict") == "malicious" for c in reviewed):
    overall["verdict"] = "malicious"
  elif flagged and overall["verdict"] == "benign_noise":
    overall["verdict"] = "suspicious"
  overall["highest_severity"] = max([overall["highest_severity"]] + [c.get("severity") for c in reviewed],
                                    key=lambda x: rank(SEVERITY, x), default=None)
  overall["tools_included"] = sorted(set(overall["tools_included"]) | {"pcap"})
  outbound = [c["entity_id"] for c in clusters
              if c.get("direction") == "outbound" or c.get("role") == "compromised_host"
              or any("outbound" in str(e) for e in c.get("evidence") or [])]
  if actors:  # the actors file states the direction, no need to guess from text
    ids = {c["entity_id"] for c in clusters}
    outbound = sorted({a["entity_id"] for a in actors if a["direction_hint"] == "outbound"} & ids)
  overall["pcap"] = {
    "clusters": len(clusters),
    "reviewed_by_model": len(reviewed),
    "flagged": len(flagged),
    # our own hosts contacting outside, worth a manual look on a live honeypot
    "possibly_outbound": outbound,
  }
  overall["summary"] += f" {len(flagged)} of {len(clusters)} pcap flow clusters flagged."
  # link each IP to its clusters: all IPs from the actors file, otherwise only the top 5 per cluster
  links = {}
  for a in actors:
    links.setdefault(a["src_ip"], set()).add(a["entity_id"])
  if not actors:
    for c in clusters:
      for ip in (c.get("members") or {}).get("top_source_ips", {}):
        links.setdefault(ip, set()).add(c["entity_id"])
  for v in merged:
    v["pcap_clusters"] = sorted(links.get(v["entity_id"], set()) & {c["entity_id"] for c in clusters})
  overall["pcap"]["ips_also_in_other_tools"] = sum(bool(v["pcap_clusters"]) for v in merged)


def facts_for_model(overall, tools):
  """Numbers and fixed labels only: no URLs, user agents or commands written by attackers."""
  cowrie = (tools.get("cowrie") or {}).get("summary", {})
  suricata = (tools.get("suricata") or {}).get("summary", {})
  keys = ("ips_total", "ips_tried_login", "ips_logged_in", "ips_ran_commands",
          "ips_tried_exploit", "ips_used_as_proxy", "skill_counts")
  return {
    "overall": overall,
    "cowrie": {k: cowrie.get(k) for k in keys},
    "suricata": {"total_alerts": suricata.get("total_alerts"),
                 "unique_source_ips": suricata.get("unique_source_ips"),
                 "cves": [{"cve": c["cve"], "alerts": c["alerts"]} for c in suricata.get("cves", [])[:10]]},
    # top 10 source IPs only, so this is a minimum
    "maritime": {"seatel_login_posts_at_least":
                 sum(x["count"] for x in suricata.get("seatel_login_attempts_by_ip", []))},
  }


def ask_model(facts):
  """The model's text, or None if no model is set up. Raises OSError/ValueError/TypeError if the call or the reply fails."""
  if not llm.configured(NAME):
    print("No LLM configured (LLM_BASE_URL / LLM_API_KEY / LLM_MODEL in .env), writing the summary without text")
    return None
  narrative = llm.parse_json(llm.chat(NAME, PROMPT, json.dumps(facts)))
  if not isinstance(narrative, dict):
    raise TypeError(f"expected a JSON object, got {type(narrative).__name__}")
  return narrative


def run(cfg):
  results = cfg.results_dir.resolve()
  cowrie = results / "verdicts" / "cowrie.json"
  if cowrie.is_file():
    files = [cowrie]
  else:
    files = [f for f in sorted(results.rglob("cowrie.json")) if "logs" not in f.parts]
  suricata = results / "verdicts" / "suricata.json"
  if suricata.is_file():
    files.append(suricata)
  pcap = results / "verdicts" / "pcap.json"
  if not pcap.is_file():
    pcap = results / "verdicts" / "pcap_lean.json"
  clusters = []
  if pcap.is_file():
    print(f"reading {pcap}")
    clusters = json.loads(pcap.read_text())
  if not files and not clusters:
    raise MissingInput(f"no Cowrie, Suricata or pcap results in {results}. Run those steps first.")

  groups, tools = {}, {}
  for path in files:
    print(f"reading {path}")
    for entry in load(path, tools):
      groups.setdefault((entry.get("entity_type"), entry.get("entity_id")), []).append(entry)

  merged = [merge(entries) for entries in groups.values()]
  merged.sort(key=lambda v: (rank(VERDICT, v["verdict"]), rank(SEVERITY, v["severity"]),
                             v["source_count"]), reverse=True)
  overall = overall_verdict(merged, tools)
  warnings = []
  if clusters and not same_period(clusters, merged):
    warnings.append("pcap left out: its time period does not overlap the other results")
    print(f"WARNING: {warnings[0]}")
    clusters = []
  if clusters:
    add_pcap(clusters, merged, overall, load_actors(results))
  overall["warnings"] = warnings

  overall["tools_missing"] = sorted({"cowrie", "suricata", "pcap"} - set(overall["tools_included"]))
  if overall["tools_missing"]:
    overall["summary"] += f" No results from: {', '.join(overall['tools_missing'])}."
  # nothing was judged (e.g. only unreviewed pcap clusters), so don't call it harmless
  if not merged and not overall.get("pcap", {}).get("reviewed_by_model"):
    overall["verdict"] = "unknown"

  try:
    narrative = ask_model(facts_for_model(overall, tools))
  except (OSError, ValueError, TypeError, KeyError) as e:     # OSError covers refused connections, timeouts and HTTP errors
    print(f"Model call failed, writing the summary without text: {e}")
    narrative = None

  output = results / "summary.json"
  output.write_text(json.dumps({
    "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
    "overall": overall, "narrative": narrative, "tools": tools, "verdicts": merged,
    "pcap_clusters": clusters,
    # cluster plots from the pcap analysis, for the HTML report (paths relative to the results folder)
    "figures": sorted(f.relative_to(results).as_posix() for f in results.rglob("cluster_*.png")) if clusters else [],
  }, indent=2))
  print(f"{overall['verdict']}: {len(merged)} IPs written to {output}")

  short = results / "summary_short.json"                                   
  short.write_text(json.dumps({"generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
                               "overall": overall, "narrative": narrative}, indent=2))
  print(f"short version written to {short}")
