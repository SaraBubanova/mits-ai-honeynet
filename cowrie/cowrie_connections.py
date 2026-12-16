# Connection-level analysis of Cowrie logs
# Step 1 of the pipeline: works for every IP, also the ones that never logged in.
# usage: python3 <path>/cowrie_connections.py <folder with cowrie logs>
#
# Writes in the current folder:
#   cowrie_per_ip.json  - one record per attacker IP, for the team (contains IPs, keep local)
#   summary.txt         - the "Connections" section: overall numbers, SSH tools,
#                         SSH fingerprints (hassh), telnet exploit attempts (no IPs)

import gzip
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from cowrie_analysis import find_logs, write_summary_section


def open_log(path):
  # daily files can be zipped (.gz) or plain
  if path.suffix == ".gz":
    return gzip.open(path, "rt", errors="replace")
  return open(path, "r", errors="replace")


folder = sys.argv[1] if len(sys.argv) > 1 else "."
files = find_logs(folder)  # same files as cowrie_analysis.py
print(f"{len(files)} files to process")

# per IP
ip = defaultdict(lambda: {
  "sessions": 0, "first": None, "last": None, "days": set(),
  "protocols": Counter(), "tools": Counter(), "durations": [],
  "login_attempts": 0, "exploit_attempts": 0,
  "hasshs": Counter(), "cves": Counter(),
})
# per SSH program and per fingerprint
tool_conn, tool_ips = Counter(), defaultdict(set)
hassh_conn, hassh_ips, hassh_tools = Counter(), defaultdict(set), defaultdict(Counter)
# telnet exploit attempts
exploits = Counter()
exploit_ips = defaultdict(set)
exploit_dates = defaultdict(list)
events = Counter()
session_version = {}

for n, path in enumerate(files, 1):
  with open_log(path) as f:
    for line in f:
      try:
        e = json.loads(line)
      except json.JSONDecodeError:
        continue
      eid = e.get("eventid")
      src = e.get("src_ip")
      ts = e.get("timestamp", "")
      if not src:
        continue
      events[eid] += 1
      p = ip[src]

      if eid == "cowrie.session.connect":
        p["sessions"] += 1
        p["protocols"][e.get("protocol", "?")] += 1
        if ts:
          p["days"].add(ts[:10])
          if p["first"] is None or ts < p["first"]:
            p["first"] = ts
          if p["last"] is None or ts > p["last"]:
            p["last"] = ts

      elif eid == "cowrie.session.closed":
        if e.get("duration") is not None:
          p["durations"].append(float(e["duration"]))

      elif eid == "cowrie.client.version":
        v = e.get("version", "?")
        tool_conn[v] += 1
        tool_ips[v].add(src)
        p["tools"][v] += 1
        session_version[e.get("session")] = v

      elif eid == "cowrie.client.kex":
        h = e.get("hassh", "?")
        hassh_conn[h] += 1
        hassh_ips[h].add(src)
        p["hasshs"][h] += 1
        # the kex line has no program name: take it from the same session's version line
        hassh_tools[h][session_version.pop(e.get("session"), "?")] += 1

      elif eid in ("cowrie.login.failed", "cowrie.login.success"):
        p["login_attempts"] += 1

      elif eid == "cowrie.telnet.exploit_attempt":
        cve = e.get("cve", "?")
        exploits[cve] += 1
        exploit_ips[cve].add(src)
        exploit_dates[cve].append(ts[:10])
        p["exploit_attempts"] += 1
        p["cves"][cve] += 1

  if n % 10 == 0 or n == len(files):
    print(f"  {n}/{len(files)} files read")

# one record per attacker IP, for the join with the PCAP and Suricata outputs
records = []
for a, p in sorted(ip.items(), key=lambda x: -x[1]["sessions"]):
  main_hassh = p["hasshs"].most_common(1)[0][0] if p["hasshs"] else None
  records.append({
    "src_ip": a,
    "sessions": p["sessions"],
    "first_seen": p["first"],
    "last_seen": p["last"],
    "days_active": len(p["days"]),
    "protocols": dict(p["protocols"]),
    "ssh_tool": p["tools"].most_common(1)[0][0] if p["tools"] else None,
    "hassh": main_hassh,
    "tool_group_size": len(hassh_ips[main_hassh]) if main_hassh else None,
    "login_attempts": p["login_attempts"],
    "exploit_attempts": dict(p["cves"]),
    "country": None,      # filled in later from AbuseIPDB
    "abuse_score": None,  # filled in later from AbuseIPDB
    "skill": None,        # needs logins (cowrie_analysis.py)
    "fingerprints": {},   # needs logins (LogPrecis)
  })
Path("cowrie_per_ip.json").write_text(json.dumps(records, indent=2))

total_sessions = sum(p["sessions"] for p in ip.values())
lines = [
  f"Files: {len(files)}",
  f"Different IPs: {len(ip):,}",
  f"Sessions: {total_sessions:,}",
  f"Different SSH programs: {len(tool_conn):,}",
  f"Different SSH fingerprints (hassh): {len(hassh_conn):,}",
  f"IPs that tried to log in: {sum(1 for p in ip.values() if p['login_attempts']):,}",
  "",
  "IPs by number of sessions:",
]
buckets = [(1, 1), (2, 10), (11, 100), (101, 1000), (1001, 10**9)]
for lo, hi in buckets:
  k = sum(1 for p in ip.values() if lo <= p["sessions"] <= hi)
  label = f"{lo}" if lo == hi else (f"{lo}+" if hi == 10**9 else f"{lo}-{hi}")
  lines.append(f"  {label:>8} sessions: {k:,} IPs")
lines += ["", "Telnet exploit attempts:"]
for cve, c in exploits.most_common():
  dates = sorted(exploit_dates[cve])
  lines.append(f"  {cve}: {c} attempts from {len(exploit_ips[cve])} IPs, "
               f"first {dates[0]}, last {dates[-1]}")
lines += ["", "Events:"] + [f"  {c:>10,}  {k}" for k, c in events.most_common()]

lines += ["", "SSH programs (top 20): connections, different IPs"]
for v, c in tool_conn.most_common(20):
  lines.append(f"  {c:>8,}  {len(tool_ips[v]):>6,}  {v}")
lines += ["", "SSH fingerprints / hassh (top 20): connections, different IPs, main programs"]
for h, c in hassh_conn.most_common(20):
  progs = "; ".join(f"{t} ({k})" for t, k in hassh_tools[h].most_common(3))
  lines.append(f"  {c:>8,}  {len(hassh_ips[h]):>6,}  {h}  {progs}")

write_summary_section("Connections", lines)
print("\n".join(lines[:6]))
print("\nDone: cowrie_per_ip.json (contains IPs: keep it local) and summary.txt")
