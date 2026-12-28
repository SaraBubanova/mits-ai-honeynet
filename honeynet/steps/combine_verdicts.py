#!/usr/bin/env python3
"""Merge the per-tool verdict files into one verdict per entity (usually an IP).

usage: python3 combine_verdicts.py cowrie.json [suricata.json pcap.json] [-o verdict.json]
The output contains real IPs: never commit it.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path

# higher index = more serious; unknown values rank lowest
SEVERITY = ["info", "low", "medium", "high", "critical"]
VERDICT = ["benign", "suspicious", "malicious"]
STATUS = ["none", "attempted", "confirmed"]


def rank(scale, value):
  return scale.index(value) if value in scale else -1


def parse_time(text):
  """Handles ...Z, ...+0000 and ...+00:00. No time zone is read as UTC."""
  if not text:
    return None
  text = re.sub(r"Z$", "+00:00", text)
  text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
  t = datetime.fromisoformat(text)
  return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def from_suricata(data):
  """Per-IP entries from suricata_pipeline.py output (it only lists the top source IPs)."""
  summary = data["summary"]
  entries = []
  for ip in summary["top_source_ips"]:
    cves = [c["cve"] for c in summary["cves"] if ip["ip"] in c["top_src_ips"]]
    repeated = {1000002, 1000026, 1000027} & set(ip["sids"])  # login attempts, repeated SYNs
    severity = "medium" if cves else "low" if repeated else "info"
    text = f"{ip['alerts']} Suricata alert(s), rule IDs {', '.join(map(str, ip['sids']))}."
    entries.append({
      "source": "suricata", "entity_type": "ip", "entity_id": ip["ip"],
      "severity": severity, "confidence": 0.6, "summary": text,
      "label": "Exploit attempt" if cves else "Brute force or scan" if repeated else "Alert traffic",
      "first_seen": ip["first_seen"], "last_seen": ip["last_seen"],
      "evidence": [text] + [f"Alert for {c}" for c in cves],
    })
  return entries


def load(path, tools):
  data = json.loads(Path(path).read_text())
  if isinstance(data, dict) and "summary" in data:  # keep each tool's run-wide results
    name = "suricata" if "total_alerts" in data["summary"] else "cowrie"
    tools[name] = {"summary": data["summary"], "overall_verdict": data.get("verdict")}
    if name == "suricata":
      return from_suricata(data)
  if isinstance(data, dict):
    data = data.get("verdicts", [data])
  return data


def unique(items):
  seen = {json.dumps(i, sort_keys=True): i for i in items}
  return list(seen.values())


def merge(entries):
  # the most serious entry gives the label and role
  top = max(entries, key=lambda e: (rank(VERDICT, e.get("verdict")), rank(SEVERITY, e.get("severity"))))

  def worst(field, scale):
    return max((e.get(field) for e in entries), key=lambda v: rank(scale, v))

  def collect(field):
    return unique([x for e in entries for x in e.get(field) or []])

  evidence = []
  for e in entries:
    for item in e.get("evidence") or []:
      if isinstance(item, str):  # plain-text evidence, as in the team schema
        item = {"claim": item, "tool": e.get("source")}
      evidence.append(item)

  firsts = [e["first_seen"] for e in entries if e.get("first_seen")]
  lasts = [e["last_seen"] for e in entries if e.get("last_seen")]
  sources = sorted({e.get("source", "?") for e in entries})

  result = {
    "entity_type": top.get("entity_type"),
    "entity_id": top.get("entity_id"),
    "verdict": worst("verdict", VERDICT),
    "severity": worst("severity", SEVERITY),
    "compromise_status": worst("compromise_status", STATUS),
    "confidence": max((e.get("confidence") or 0 for e in entries)),
    "label": top.get("label"),
    "role": top.get("role"),
    "sources": sources,
    "source_count": len(sources),
    "first_seen": min(firsts, key=parse_time, default=None),
    "last_seen": max(lasts, key=parse_time, default=None),
    "summaries": {e.get("source", "?"): e.get("summary") for e in entries},
    "behaviours": collect("behaviours"),
    "stages": collect("stages"),
    "indicators": collect("indicators"),
    "related_entities": collect("related_entities"),
    "evidence": unique(evidence),
    "data_gaps": collect("data_gaps"),
  }
  for field in ("country", "abuse_score", "skill"):
    result[field] = next((e[field] for e in entries if e.get(field) is not None), None)
  return result


def overall_verdict(merged, tools):
  """One rule-based verdict for the whole run, counted from the per-IP entries."""
  malicious = sum(v["verdict"] == "malicious" for v in merged)
  suspicious = sum(v["verdict"] != "malicious" and
                   (v["verdict"] == "suspicious" or rank(SEVERITY, v["severity"]) >= 1) for v in merged)
  verdict = "malicious" if malicious else "suspicious" if suspicious else "benign_noise"
  severities = {name: sum(v["severity"] == name for v in merged) for name in SEVERITY}
  both = sum(v["source_count"] > 1 for v in merged)
  model = (tools.get("suricata") or {}).get("overall_verdict") or {}
  return {
    "verdict": verdict,
    "highest_severity": max((v["severity"] for v in merged), key=lambda x: rank(SEVERITY, x), default=None),
    "summary": f"{len(merged)} IPs assessed: {malicious} malicious, {suspicious} suspicious. "
               f"{severities['high'] + severities['critical']} high or critical. "
               f"{both} seen by more than one tool.",
    "ips_by_severity": severities,
    "tools_included": sorted({s for v in merged for s in v["sources"]}),
    # shown for comparison only, it does not change the verdict above
    "suricata_model_verdict": model.get("overall_verdict"),
  }