"""All verdicts + maritime patterns -> one combined summary (model call).

Verdict and counts are computed in code. The model only writes the text.
Input:  <results>/verdicts/suricata.json and pcap.json, and any cowrie.json under <results>/
Pcap judges flow clusters, not IPs, so those are listed separately under "pcap_clusters".
Output: <results>/summary.json   (contains IPs, never commit it)
Needs combine_verdicts.py in the same folder, and Ollama running for the text.
"""
import json
from datetime import datetime, timezone

import requests

from ..config import MissingInput
from .combine_verdicts import SEVERITY, VERDICT, load, merge, overall_verdict, rank

NAME = "summary"
OLLAMA_URL = "http://localhost:11434"
MODEL = "qwen3:8b"

PROMPT = """You are a SOC analyst summarising a maritime honeypot (fake SeaTel VSAT web UI,
SSH and Telnet). All traffic to it is unsolicited. Use only the numbers given, and do not
change the verdict. Reply only with JSON:
{"executive_summary": "<2-4 sentences>", "key_findings": ["..."], "recommended_actions": ["..."]}"""


def add_pcap(clusters, merged, overall):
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
  overall["pcap"] = {
    "clusters": len(clusters),
    "reviewed_by_model": len(reviewed),
    "flagged": len(flagged),
    # our own hosts contacting outside, worth a manual look on a live honeypot
    "possibly_outbound": outbound,
  }
  overall["summary"] += f" {len(flagged)} of {len(clusters)} pcap flow clusters flagged."
  # link each IP to the clusters it is a top source of (pcap only lists the top 5 per cluster)
  for v in merged:
    v["pcap_clusters"] = [c["entity_id"] for c in clusters
                          if v["entity_id"] in (c.get("members") or {}).get("top_source_ips", {})]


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
  response = requests.post(f"{OLLAMA_URL}/api/chat", timeout=900, json={
    "model": MODEL, "stream": False, "format": "json", "think": False,
    "options": {"temperature": 0.1},
    "messages": [{"role": "system", "content": PROMPT},
                 {"role": "user", "content": json.dumps(facts)}],
  })
  response.raise_for_status()
  return json.loads(response.json()["message"]["content"])


def run(cfg):
  results = cfg.results_dir.resolve()
  files = sorted(results.rglob("cowrie.json"))
  files = [f for f in files if "logs" not in f.parts]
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
  if clusters:
    add_pcap(clusters, merged, overall)

  overall["tools_missing"] = sorted({"cowrie", "suricata", "pcap"} - set(overall["tools_included"]))
  if overall["tools_missing"]:
    overall["summary"] += f" No results from: {', '.join(overall['tools_missing'])}."
  # nothing was judged (e.g. only unreviewed pcap clusters), so don't call it harmless
  if not merged and not overall.get("pcap", {}).get("reviewed_by_model"):
    overall["verdict"] = "unknown"

  try:
    narrative = ask_model(facts_for_model(overall, tools))
  except (requests.RequestException, ValueError, KeyError) as e:
    print(f"Model call failed, writing the summary without text: {e}")
    narrative = None

  output = results / "summary.json"
  output.write_text(json.dumps({
    "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    "overall": overall, "narrative": narrative, "tools": tools, "verdicts": merged,
    "pcap_clusters": clusters,
  }, indent=2))
  print(f"{overall['verdict']}: {len(merged)} IPs written to {output}")