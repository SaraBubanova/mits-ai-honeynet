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
# Output: cowrie.json in the output folder (contains IPs, never commit it):
#   "summary"   totals and top lists, counted in code (small: this is what an LLM report should read)
#   "verdicts"  one entry per IP that did more than connect
# and events/cowrie.csv in the output folder: one row per session (all IPs) with its times and the
#   attacker's source port, for honeynet/steps/correlate.py. Also contains IPs, never commit it.
# The numbers are printed at the end (IPs masked). Temporary files are deleted.
# The AbuseIPDB cache is kept outside the output folder (see ABUSEIPDB_CACHE in cowrie_analysis.py).

import csv
import json
import re
import shutil
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cowrie_analysis import (
  ABUSEIPDB_KEY,
  DailyLimitReached,
  find_logs,
  load_cache,
  open_log,
  query_abuseipdb,
  save_cache,
)

DEFAULT_LOGS = HERE.parent / "logs" / "cowrie"
DEFAULT_OUTPUT = HERE / "results"
ABUSE_LIMIT = 900            # with this many active IPs or fewer, all are looked up on AbuseIPDB
BUSY_SESSIONS = 1000         # with more IPs, only these are looked up:
SMALL_GROUP = 10             #   busy IPs, IPs in small SSH tool groups, exploit attempts
CAMPAIGN_MAX_IPS = 20        # a campaign = a rare SSH fingerprint (hassh) shared by 2 to this many IPs
MAX_VERDICTS = None          # no limit: every IP that did more than connect gets a verdict
# Same columns as EVENT_COLUMNS in honeynet/steps/correlate.py (tests/test_correlate.py checks this).
EVENT_COLUMNS = ["source", "src_ip", "start", "end", "kind", "label",
                 "src_port", "dest_port", "count", "ref", "direction", "answered"]

TACTIC_IDS = {"Discovery": "TA0007", "Execution": "TA0002", "Persistence": "TA0003",
              "Defense Evasion": "TA0005", "Impact": "TA0040"}
WHAT_IT_DOES = {"Discovery": "explores the system", "Execution": "runs code",
                "Persistence": "tries to keep access", "Defense Evasion": "weakens defences",
                "Impact": "kills or disrupts processes"}
DATA_GAPS = [
  "Cowrie only imitates a Linux shell, so commands did not really run and attackers may notice that.",
  "LogPrecis attack stages were checked by hand on 15 scripts: the main stage was right in 14 of 15, but extra or missing secondary stages happen, so treat stages as a strong indication, not exact.",
  "For IPs with only one or two sessions the bot rules cannot detect automation, so 'script kiddie' or 'intermediate' there means 'not enough behavioural evidence', not 'human'.",
  "Country and abuse score come from AbuseIPDB at lookup time, not from the time of the attack.",
  "Country is where the IP address is registered, not necessarily where the attacker is (VPNs, rented servers, infected machines).",
  "Campaigns are IPs sharing the same rare SSH fingerprint (2 to 20 IPs): a strong hint, not proof, that they are one actor.",
]


def mask(text):
  return re.sub(r"(?<![\d.])\d{1,3}(\.\d{1,3}){3}(?![\d.])", "x.x.x.x", text)


# ---------- 1. connections

def session_event(sessions, e, eid, src, ts):
  """Keep what the correlator needs per session: when, which connection, and what happened in it."""
  s = e.get("session")
  if not s:
    return
  if eid == "cowrie.session.connect":
    sessions[s] = {"src_ip": src, "start": ts, "end": ts, "src_port": e.get("src_port"),
                   "dest_port": e.get("dst_port"), "protocol": e.get("protocol", "?"), "login": "", "commands": 0}
    return
  row = sessions.get(s)
  if row is None:      # the log starts in the middle of this session
    return
  if eid == "cowrie.session.closed":
    row["end"] = ts or row["end"]
  elif eid == "cowrie.login.success":
    row["login"] = "login success"
  elif eid == "cowrie.login.failed" and row["login"] != "login success":
    row["login"] = "login failed"
  elif eid == "cowrie.command.input":
    row["commands"] += 1


def write_events(sessions, path):
  """One row per session, in time order."""
  path.parent.mkdir(parents=True, exist_ok=True)
  with open(path, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
    writer.writeheader()
    for sid, r in sorted(sessions.items(), key=lambda x: x[1]["start"]):
      label = f"{r['protocol']}: {r['login'] or 'no login'}"
      if r["commands"]:
        label += f", {r['commands']} command(s)"
      writer.writerow({"source": "cowrie", "src_ip": r["src_ip"], "start": r["start"], "end": r["end"],
                       "kind": "session", "label": label, "src_port": r["src_port"], "dest_port": r["dest_port"],
                       "count": 1, "ref": sid, "direction": "inbound", "answered": ""})
  return len(sessions)


def connections(folder):
  files = find_logs(folder)
  print(f"{len(files)} log files")
  ip = defaultdict(lambda: {"sessions": 0, "first": None, "last": None, "days": set(),
                            "protocols": Counter(), "tools": Counter(), "hasshs": Counter(), "cves": Counter(),
                            "login_attempts": 0, "login_successes": 0, "proxy_requests": 0, "durations": []})
  hassh_ips, tool_ips = defaultdict(set), defaultdict(set)
  hassh_conn, tool_conn = Counter(), Counter()
  sessions = {}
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
        session_event(sessions, e, eid, src, ts)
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
        elif eid == "cowrie.session.closed":
          # older Cowrie: "duration" in seconds, newer Cowrie: "duration_ms" in milliseconds
          if e.get("duration") is not None:
            p["durations"].append(float(e["duration"]))
          elif e.get("duration_ms") is not None:
            p["durations"].append(e["duration_ms"] / 1000)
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
      "median_session_seconds": round(statistics.median(p["durations"]), 1) if p["durations"] else None,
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
  stats = {"hassh_ips": hassh_ips, "hassh_conn": hassh_conn, "tool_ips": tool_ips, "tool_conn": tool_conn,
           "sessions": sessions}
  return records, stats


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


def campaign_members(r, hassh_ips):
  """Other IPs with the same rare SSH fingerprint (shared by 2 to CAMPAIGN_MAX_IPS IPs): likely the same campaign."""
  members = hassh_ips.get(r["hassh"], set()) if r["hassh"] else set()
  if 2 <= len(members) <= CAMPAIGN_MAX_IPS:
    return sorted(members - {r["src_ip"]})
  return []


def verdict_for(r, hassh_ips):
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
  # most serious stages first in the label (the stages list below keeps the real order)
  serious = sorted(tactics, key=lambda t: t not in ("Persistence", "Impact", "Defense Evasion"))
  doing = " and ".join(WHAT_IT_DOES[t] for t in serious[:2]) if tactics else \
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
    # Cowrie fields the client asks about (not in pcap's verdict.schema.json)
    "country": r.get("country"),
    "abuse_score": r.get("abuse_score"),
    "skill": r.get("skill"),
    "days_active": r["days_active"],
    "median_session_seconds": r["median_session_seconds"],
    "proxy_requests": r["proxy_requests"],
  }
  related = campaign_members(r, hassh_ips)
  if related:
    v["related_entities"] = related
  if r["ssh_tool"]:
    v["indicators"].append({"type": "ssh_banner", "value": r["ssh_tool"][:100]})
  if r["hassh"]:
    v["indicators"].append({"type": "hassh", "value": r["hassh"]})
  return v


def is_active(r):
  """Did more than connect: tried to log in, typed commands, tried an exploit or used the honeypot as a proxy."""
  return bool(r["login_attempts"] or r["exploit_attempts"] or r["proxy_requests"] or r.get("fingerprints"))


def verdicts(records, stats):
  chosen = [r for r in records if is_active(r)]
  chosen.sort(key=lambda r: (not r.get("fingerprints"), -r["sessions"]))
  return [verdict_for(r, stats["hassh_ips"]) for r in chosen[:MAX_VERDICTS]], len(chosen)


def median_or_none(values):
  values = [x for x in values if x is not None]
  return round(statistics.median(values), 1) if values else None


def build_summary(records, stats):
  """Totals and top lists for the whole run, counted in code. No IP addresses in here."""
  active = [r for r in records if is_active(r)]
  scored = [r["abuse_score"] for r in active if r.get("abuse_score") is not None]
  fingerprints = Counter()
  for r in active:
    fingerprints.update(r.get("fingerprints") or {})
  campaigns = [{"hassh": h, "ips": len(ips), "connections": stats["hassh_conn"][h]}
               for h, ips in stats["hassh_ips"].items() if 2 <= len(ips) <= CAMPAIGN_MAX_IPS]
  campaigns.sort(key=lambda c: -c["connections"])
  return {
    "period": {"first": min((r["first_seen"] for r in records if r["first_seen"]), default=None),
               "last": max((r["last_seen"] for r in records if r["last_seen"]), default=None)},
    "ips_total": len(records),
    "sessions_total": sum(r["sessions"] for r in records),
    "ips_only_connected": len(records) - len(active),
    "ips_tried_login": sum(1 for r in records if r["login_attempts"]),
    "ips_logged_in": sum(1 for r in records if r["login_successes"]),
    "ips_ran_commands": sum(1 for r in records if r.get("fingerprints")),
    "ips_tried_exploit": sum(1 for r in records if r["exploit_attempts"]),
    "ips_used_as_proxy": sum(1 for r in records if r["proxy_requests"]),
    "skill_counts": dict(Counter(r["skill"] for r in active if r.get("skill")).most_common()),
    "top_countries": [{"country": c, "ips": n}
                      for c, n in Counter(r["country"] for r in active if r.get("country")).most_common(10)],
    "ips_without_country": sum(1 for r in active if not r.get("country")),
    "abuse_scores": {"high_75_plus": sum(1 for x in scored if x >= 75),
                     "medium_25_74": sum(1 for x in scored if 25 <= x < 75),
                     "low_0_24": sum(1 for x in scored if x < 25),
                     "no_score": len(active) - len(scored)},
    "activity": {"median_days_active": median_or_none([r["days_active"] for r in active]),
                 "max_days_active": max((r["days_active"] for r in active), default=None),
                 "median_session_seconds": median_or_none([r["median_session_seconds"] for r in active])},
    "top_ssh_tools": [{"tool": mask(t), "ips": len(stats["tool_ips"][t]), "connections": n}
                      for t, n in stats["tool_conn"].most_common(10)],
    "top_fingerprints": [{"fingerprint": fp, "sessions": n} for fp, n in fingerprints.most_common(10)],
    "campaigns": campaigns[:10],
    # the 10 most active attackers, so a report can name them without reading every verdict
    "top_attackers": [{"ip": r["src_ip"].replace(".", "[.]"), "country": r.get("country"), "skill": r.get("skill"),
                       "sessions": r["sessions"], "days_active": r["days_active"], "abuse_score": r.get("abuse_score")}
                      for r in sorted(active, key=lambda r: -r["sessions"])[:10]],
  }


# ---------- run everything

STAGES = ["connections", "bot_rules_logprecis", "abuseipdb", "verdicts"]


def stage(name):
  """A stage header in the pipeline's style: the pipeline window shows it as a blue header."""
  print(f"\nINFO: === [{STAGES.index(name) + 1}/{len(STAGES)}] {name} ===", flush=True)


def main(folder=DEFAULT_LOGS, out_dir=DEFAULT_OUTPUT, events=None):
  """events: where the per-session events go (default out_dir/events/cowrie.csv)."""
  folder, out_dir = Path(folder), Path(out_dir)
  events = Path(events) if events else out_dir / "events" / "cowrie.csv"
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
    stage("connections")
    records, stats = connections(folder)
    # written now, from the logs alone, so the correlator has them even if a later stage fails
    print(f"{write_events(stats['sessions'], events):,} sessions written to {events}")
    stage("bot_rules_logprecis")
    classified = analysis(folder, work)
    for r in records:
      c = classified.get(r["src_ip"])
      if c:
        r["skill"] = c["skill"].split(":")[0]
        r["fingerprints"] = c["fingerprints"]
        r["keyword_hits"] = c.get("keyword_hits", {})
    stage("abuseipdb")
    abuseipdb(records)
    stage("verdicts")
    result, n_active = verdicts(records, stats)
    summary = build_summary(records, stats)
    Path(output).write_text(json.dumps({"generated_at": datetime.now().isoformat(timespec="seconds"),
                                        "summary": summary, "verdicts": result}, indent=2))
    print(f"{len(result)} verdicts written to {output} ({n_active} IPs did more than connect, {len(records):,} IPs in total)")
    print(f"Summary: {summary['ips_only_connected']:,} only connected, {summary['ips_tried_login']:,} tried to log in, "
          f"{summary['ips_ran_commands']:,} ran commands, {summary['ips_used_as_proxy']:,} used it as a proxy; "
          f"top countries: {', '.join(c['country'] + ' ' + str(c['ips']) for c in summary['top_countries'][:5]) or '-'}")
    scored = {r["src_ip"] for r in records if r.get("abuse_score") is not None}
    missing = [ip for ip in classified if ip not in scored]
    if missing and ABUSEIPDB_KEY != "none":
      print(f"Warning: {len(missing)} of {len(classified)} IPs with commands have no AbuseIPDB result yet. "
            "Their bot/script_kiddie label may change. Run again tomorrow, the cache keeps what is done.")
  finally:
    shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
  main(*sys.argv[1:3])
