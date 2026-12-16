# Fill in country and abuse_score in results/cowrie_per_ip.json with AbuseIPDB
# Run it from the same folder as cowrie_connections.py (the one with results/); run_cowrie.py does this.
# usage: python3 <path>/cowrie_abuseipdb.py
#
# With 900 IPs or fewer it looks up all of them. With more, only the ones that matter most
# (free plan = 1000 lookups a day):
#   - busiest IPs (more than BUSY_SESSIONS sessions)
#   - IPs in small tool groups (fingerprint shared by SMALL_GROUP IPs or fewer)
#   - IPs that tried a telnet exploit
# Uses the same cache as cowrie_analysis.py, so a second run continues where the first stopped.

import json
import time
from pathlib import Path
from cowrie_analysis import (query_abuseipdb, load_cache, save_cache,
                             DailyLimitReached, ABUSEIPDB_KEY)

BUSY_SESSIONS = 1000
SMALL_GROUP = 10

path = Path("results/cowrie_per_ip.json")
records = json.loads(path.read_text())

# small dataset: look up every IP; big dataset: only the ones that matter most
if len(records) <= 900:
  targets = records
else:
  targets = [r for r in records if
             r["sessions"] > BUSY_SESSIONS
             or (r["tool_group_size"] is not None and r["tool_group_size"] <= SMALL_GROUP)
             or r["exploit_attempts"]]
print(f"{len(records):,} IPs, {len(targets)} chosen for AbuseIPDB")

if ABUSEIPDB_KEY == "none":
  raise SystemExit("No ABUSEIPDB_KEY found in .env")

cache = load_cache()
todo = [r["src_ip"] for r in targets if r["src_ip"] not in cache]
print(f"{len(targets) - len(todo)} already in cache, {len(todo)} to look up")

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

filled = 0
for r in records:
  info = cache.get(r["src_ip"])
  if info:
    r["country"] = info["countryCode"]
    r["abuse_score"] = info["abuseConfidenceScore"]
    filled += 1
path.write_text(json.dumps(records, indent=2))
print(f"Done. country and abuse_score filled in for {filled} IPs")
