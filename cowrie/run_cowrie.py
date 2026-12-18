# The whole Cowrie part: Cowrie logs in, one file out (cowrie.json).
# usage: python3 cowrie/run_cowrie.py [logs folder] [output folder]
#   defaults: logs from logs/cowrie/, output to cowrie/results/cowrie.json (both git-ignored)
#
#   1. connections   every IP: visits, SSH tool, hassh, logins, exploit attempts, proxy requests
#   2. analysis      IPs that typed commands: bot/script kiddie + LogPrecis attack stages
#                    (cowrie_analysis.py, Jesus's script with our fixes)
#   3. AbuseIPDB     abuse score, country, whitelisted
#   4. verdicts      one verdict per IP that did more than connect, in the team's format
#                    (honeynet/schemas/verdict.schema.json)
#
# Output: cowrie.json in the output folder (contains IPs, never commit it).
# The numbers are printed at the end (IPs masked). Temporary files are deleted.
# The AbuseIPDB cache is kept outside the output folder (see ABUSEIPDB_CACHE in cowrie_analysis.py).

import json
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cowrie_analysis import (find_logs, open_log, query_abuseipdb, load_cache, save_cache,
                             DailyLimitReached, ABUSEIPDB_KEY)

DEFAULT_LOGS = HERE.parent / "logs" / "cowrie"
DEFAULT_OUTPUT = HERE / "results"
ABUSE_LIMIT = 900            # with this many active IPs or fewer, all are looked up on AbuseIPDB
BUSY_SESSIONS = 1000         # with more IPs, only these are looked up:
SMALL_GROUP = 10             #   busy IPs, IPs in small SSH tool groups, exploit attempts
MAX_VERDICTS = None          # no limit: every IP that did more than connect gets a verdict

TACTIC_IDS = {"Discovery": "TA0007", "Execution": "TA0002", "Persistence": "TA0003",
              "Defense Evasion": "TA0005", "Impact": "TA0040"}
WHAT_IT_DOES = {"Discovery": "explores the system", "Execution": "runs code",
                "Persistence": "tries to keep access", "Defense Evasion": "weakens defences",
                "Impact": "kills or disrupts processes"}
DATA_GAPS = [
  "Cowrie only imitates a Linux shell, so commands did not really run and attackers may notice that.",
  "LogPrecis attack-stage labels are not always right (spot check on 15 scripts: 9 right, 5 partly, 1 wrong).",
  "For IPs with only one or two sessions the bot/script kiddie label relies mainly on AbuseIPDB reputation.",
  "Country and abuse score come from AbuseIPDB at lookup time, not from the time of the attack.",
]


def mask(text):
  return re.sub(r"(?<![\d.])\d{1,3}(\.\d{1,3}){3}(?![\d.])", "x.x.x.x", text)


# ---------- 1. connections

def connections(folder):
  files = find_logs(folder)
  print(f"{len(files)} log files")
  ip = defaultdict(lambda: {"sessions": 0, "first": None, "last": None, "days": set(),
                            "protocols": Counter(), "tools": Counter(), "hasshs": Counter(), "cves": Counter(),
                            "login_attempts": 0, "login_successes": 0, "proxy_requests": 0})
  hassh_ips, tool_ips = defaultdict(set), defaultdict(set)
  hassh_conn, tool_conn = Counter(), Counter()
  for path in files:
    with open_log(path) as f:
      for line in f:
        try:
          e = json.loads(line)
        except json.JSONDecodeError:
          continue
        eid, src, ts = e.get("eventid"), e.get("src_ip"), e.get("timestamp", "")
        if not src:
          continue
        p = ip[src]
        if eid == "cowrie.session.connect":
          p["sessions"] += 1
          p["protocols"][e.get("protocol", "?")] += 1
          if ts:
            p["days"].add(ts[:10])
            p["first"] = ts if p["first"] is None or ts < p["first"] else p["first"]
            p["last"] = ts if p["last"] is None or ts > p["last"] else p["last"]
        elif eid == "cowrie.client.version":
          v = e.get("version", "?")
          p["tools"][v] += 1
          tool_conn[v] += 1
          tool_ips[v].add(src)
        elif eid == "cowrie.client.kex":
          h = e.get("hassh", "?")
          p["hasshs"][h] += 1
          hassh_conn[h] += 1
          hassh_ips[h].add(src)
        elif eid in ("cowrie.login.failed", "cowrie.login.success"):
          p["login_attempts"] += 1
          p["login_successes"] += eid == "cowrie.login.success"
        elif eid == "cowrie.direct-tcpip.request":
          p["proxy_requests"] += 1      # asks the honeypot to forward traffic to another host
        elif eid == "cowrie.telnet.exploit_attempt":
          p["cves"][e.get("cve", "?")] += 1

  records = []
  for a, p in sorted(ip.items(), key=lambda x: -x[1]["sessions"]):
    main_hassh = p["hasshs"].most_common(1)[0][0] if p["hasshs"] else None
    records.append({
      "src_ip": a, "sessions": p["sessions"], "first_seen": p["first"], "last_seen": p["last"],
      "days_active": len(p["days"]), "protocols": dict(p["protocols"]),
      "ssh_tool": p["tools"].most_common(1)[0][0] if p["tools"] else None,
      "hassh": main_hassh, "tool_group_size": len(hassh_ips[main_hassh]) if main_hassh else None,
      "login_attempts": p["login_attempts"], "login_successes": p["login_successes"],
      "proxy_requests": p["proxy_requests"], "exploit_attempts": dict(p["cves"]),
    })

  print(f"{len(records):,} IPs, {sum(r['sessions'] for r in records):,} sessions, "
        f"{sum(1 for r in records if r['login_successes']):,} IPs logged in, "
        f"{sum(1 for r in records if r['exploit_attempts']):,} IPs tried a Telnet exploit, "
        f"{sum(1 for r in records if r['proxy_requests']):,} IPs used the honeypot as a proxy")
  print("Top SSH programs (connections, IPs):")
  for v, c in tool_conn.most_common(5):
    print(mask(f"  {c:>8,}  {len(tool_ips[v]):>5,}  {v}"))
  print("Top SSH fingerprints / hassh (connections, IPs):")
  for h, c in hassh_conn.most_common(5):
    print(f"  {c:>8,}  {len(hassh_ips[h]):>5,}  {h}")
  return records


# ---------- 2. analysis (Jesus's bot rules + LogPrecis), in its own process

def analysis(folder, work):
  # cowrie_analysis.py writes work/ip_classification.json in the folder it runs from
  subprocess.run([sys.executable, str(HERE / "cowrie_analysis.py"), str(folder.resolve())],
                 cwd=work.parent, check=True)
  return json.loads((work / "ip_classification.json").read_text())


# ---------- 3. AbuseIPDB

def abuseipdb(records):
  if ABUSEIPDB_KEY == "none":
    print("No ABUSEIPDB_KEY in .env, skipping AbuseIPDB")
    return
  # only IPs that did more than connect end up in cowrie.json, so only those are worth a lookup
  active = [r for r in records if r["login_attempts"] or r["exploit_attempts"]
            or r["proxy_requests"] or r.get("fingerprints")]
  if len(active) <= ABUSE_LIMIT:
    targets = active
  else:
    targets = [r for r in active if r["sessions"] > BUSY_SESSIONS or r["exploit_attempts"]
               or (r["tool_group_size"] is not None and r["tool_group_size"] <= SMALL_GROUP)]
  cache = load_cache()
  todo = [r["src_ip"] for r in targets if r["src_ip"] not in cache]
  print(f"{len(targets):,} IPs chosen, {len(targets) - len(todo):,} already in cache, {len(todo):,} to look up")
  for i, a in enumerate(todo, 1):
    try:
      query_abuseipdb(a, cache)
    except DailyLimitReached:
      print("AbuseIPDB daily limit reached, run again tomorrow to continue")
      break
    if i % 10 == 0:
      save_cache(cache)
      print(f"  {i}/{len(todo)} looked up")
    time.sleep(1)
  save_cache(cache)
  for r in records:
    info = cache.get(r["src_ip"]) or {}
    r["country"] = info.get("countryCode")
    r["abuse_score"] = info.get("abuseConfidenceScore")
    r["whitelisted"] = info.get("isWhitelisted")


# ---------- 4. verdicts

def tactics_in_order(fingerprints):
  order = []
  for fp, _ in sorted(fingerprints.items(), key=lambda x: -x[1]):
    for t in fp.split(" -> "):
      if t in TACTIC_IDS and t not in order:
        order.append(t)
  return order


def verdict_for(r):
  fps, hits, cves = r.get("fingerprints") or {}, r.get("keyword_hits") or {}, r["exploit_attempts"]
  logged_in, ran_commands = r["login_successes"] > 0, bool(fps)
  tactics = tactics_in_order(fps)
  proto = "telnet" if r["protocols"].get("telnet", 0) > r["protocols"].get("ssh", 0) else "ssh"

  behaviours = []
  if r["login_attempts"] - r["login_successes"] >= 2:   # Cowrie accepts almost every password
    behaviours.append(f"{proto}_bruteforce")
  if logged_in:
    behaviours.append("login_success")
  if ran_commands:
    behaviours.append("command_execution")
  if hits.get("download"):
    behaviours.append("file_download")
  if cves:
    behaviours.append("exploit_attempt")

  if r.get("whitelisted"):
    verdict, role, severity = "suspicious", "scanner_or_researcher", "info"
  elif ran_commands or cves:
    verdict, role = "malicious", "attacker"
    severity = "high" if {"Persistence", "Impact", "Defense Evasion"} & set(tactics) or hits.get("download") else "medium"
  else:
    verdict, role, severity = "suspicious", "attacker", "low"

  who = {"bot": "Bot", "script_kiddie": "Script kiddie"}.get(r.get("skill"), "Unclassified")
  doing = " and ".join(WHAT_IT_DOES[t] for t in tactics[:2]) if tactics else \
    "tries a Telnet exploit" if cves else "logs in without commands" if logged_in else "tries to log in"

  summary = f"{r['sessions']} session(s) between {r['first_seen']} and {r['last_seen']}"
  if logged_in:
    summary += f", {r['login_successes']} successful login(s)"
  if ran_commands:
    summary += f", commands in {sum(fps.values())} session(s)"
  summary += "."
  if r.get("skill"):
    summary += f" Classified as {r['skill'].replace('_', ' ')} by the bot rules."
  if r.get("abuse_score") is not None:
    summary += f" AbuseIPDB score {r['abuse_score']}."

  evidence = [{"claim": f"{r['sessions']} session(s), {r['login_attempts']} login attempt(s), "
                        f"{r['login_successes']} successful", "tool": "cowrie", "strength": "strong"}]
  for fp, n in sorted(fps.items(), key=lambda x: -x[1])[:3]:
    evidence.append({"claim": f"{n} session(s) with attack stages {fp} (LogPrecis + correction rules)",
                     "tool": "cowrie", "strength": "moderate"})
  for cve, n in cves.items():
    evidence.append({"claim": f"{n} Telnet exploit attempt(s) for {cve}", "tool": "cowrie", "strength": "strong"})
  if r["proxy_requests"]:
    evidence.append({"claim": f"{r['proxy_requests']} request(s) to forward traffic through the honeypot (proxy use)",
                     "tool": "cowrie", "strength": "strong"})
  if r["tool_group_size"]:
    evidence.append({"claim": f"SSH fingerprint (hassh) shared by {r['tool_group_size']} IP(s)",
                     "tool": "cowrie", "strength": "moderate"})
  if r.get("abuse_score") is not None:
    evidence.append(f"AbuseIPDB abuse confidence score {r['abuse_score']}")

  v = {
    "source": "cowrie", "model": "rules+logprecis", "entity_type": "ip", "entity_id": r["src_ip"],
    "label": f"{who}: {doing}", "severity": severity, "confidence": 0.9 if (ran_commands or cves) else 0.7,
    "summary": summary, "evidence": evidence, "verdict": verdict, "behaviours": behaviours, "role": role,
    "direction": "inbound",
    "compromise_status": "confirmed" if ran_commands else "attempted",
    "first_seen": r["first_seen"], "last_seen": r["last_seen"], "event_count": r["sessions"],
    "stages": [{"tactic": TACTIC_IDS[t], "description": f"{t}: {WHAT_IT_DOES[t]}"} for t in tactics],
    "indicators": [{"type": "ip", "value": r["src_ip"].replace(".", "[.]")}],
    "data_gaps": DATA_GAPS,
  }
  if r["ssh_tool"]:
    v["indicators"].append({"type": "ssh_banner", "value": r["ssh_tool"][:100]})
  if r["hassh"]:
    v["indicators"].append({"type": "hassh", "value": r["hassh"]})
  return v


def verdicts(records):
  chosen = [r for r in records if r["login_attempts"] or r["exploit_attempts"] or r["proxy_requests"]
            or r.get("fingerprints")]
  chosen.sort(key=lambda r: (not r.get("fingerprints"), -r["sessions"]))
  return [verdict_for(r) for r in chosen[:MAX_VERDICTS]], len(chosen)


# ---------- run everything

def main(folder=DEFAULT_LOGS, out_dir=DEFAULT_OUTPUT):
  folder, out_dir = Path(folder), Path(out_dir)
  if not folder.is_dir():
    sys.exit(f"No logs folder {folder}. Put the cowrie logs there or give the folder as the first argument.")
  if out_dir.resolve() == folder.resolve():
    # Cowrie's own log is also called cowrie.json: never write the output next to the logs
    sys.exit("The output folder must be different from the logs folder.")
  out_dir.mkdir(parents=True, exist_ok=True)
  output = out_dir / "cowrie.json"
  work = out_dir / "work"     # temporary, deleted at the end
  work.mkdir(exist_ok=True)
  try:
    print("\n=== 1. connections ===")
    records = connections(folder)
    print("\n=== 2. bot rules + LogPrecis ===")
    classified = analysis(folder, work)
    for r in records:
      c = classified.get(r["src_ip"])
      if c:
        r["skill"] = c["skill"].split(":")[0]
        r["fingerprints"] = c["fingerprints"]
        r["keyword_hits"] = c.get("keyword_hits", {})
    print("\n=== 3. AbuseIPDB ===")
    abuseipdb(records)
    print("\n=== 4. verdicts ===")
    result, n_active = verdicts(records)
    Path(output).write_text(json.dumps(result, indent=2))
    print(f"{len(result)} verdicts written to {output} ({n_active} IPs did more than connect, {len(records):,} IPs in total)")
    scored = {r["src_ip"] for r in records if r.get("abuse_score") is not None}
    missing = [ip for ip in classified if ip not in scored]
    if missing and ABUSEIPDB_KEY != "none":
      print(f"Warning: {len(missing)} of {len(classified)} IPs with commands have no AbuseIPDB result yet. "
            "Their bot/script_kiddie label may change. Run again tomorrow, the cache keeps what is done.")
  finally:
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
  main(*sys.argv[1:3])
