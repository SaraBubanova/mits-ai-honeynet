# Runs the whole Cowrie part and writes one file for the team: cowrie_per_ip.json
# Run it from your output folder and give the folder with the cowrie logs
# (without a folder it uses the current one).
# usage: python3 <path>/run_cowrie.py <folder with cowrie logs>
#
#   1. cowrie_connections.py  every IP: visits, SSH tool, hassh, exploit attempts
#   2. cowrie_analysis.py     IPs that typed commands: bot/script kiddie + LogPrecis fingerprints
#   3. cowrie_abuseipdb.py    abuse score and country
#   4. merge                  skill and fingerprints into cowrie_per_ip.json
#
# Output (in the folder you run from):
#   cowrie_per_ip.json   the one file for the team (contains IPs, keep local)
#   summary.txt          all numbers for reports, no IPs
#   work/                files the steps pass on, and the AbuseIPDB cache

import json
import subprocess
import sys
from pathlib import Path

here = Path(__file__).parent
folder = sys.argv[1] if len(sys.argv) > 1 else "."

def run(script):
  print(f"\n=== {script} ===")
  subprocess.run([sys.executable, str(here / script), folder], check=True)

run("cowrie_connections.py")
run("cowrie_analysis.py")
run("cowrie_abuseipdb.py")

# put skill and fingerprints into the per-IP file
path = Path("cowrie_per_ip.json")
records = json.loads(path.read_text())
classified = json.loads(Path("work/ip_classification.json").read_text())
for r in records:
  c = classified.get(r["src_ip"])
  if c:
    r["skill"] = c["skill"].split(":")[0]
    r["fingerprints"] = c["fingerprints"]
path.write_text(json.dumps(records, indent=2))
print(f"\nDone: cowrie_per_ip.json, {len(records)} IPs, {sum(1 for r in records if r['skill'])} with a skill label")

# warn if some IPs with commands have no AbuseIPDB result yet (daily limit, or no key)
cache_path = Path("work/abuseipdb_cache.json")
cache = json.loads(cache_path.read_text()) if cache_path.exists() else {}
missing = [ip for ip in classified if ip not in cache]
if missing:
  print(f"Warning: {len(missing)} of {len(classified)} IPs with commands have no AbuseIPDB result yet.")
  print("Their bot/script_kiddie label may change. Run again tomorrow, the cache keeps what is done.")
