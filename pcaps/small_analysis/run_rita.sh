#!/usr/bin/env bash
# Import each pcap's Zeek logs into RITA (Docker) and export results to out/<pcap>/rita.csv.
# Needs Docker running. Usage: ./run_rita.sh
set -euo pipefail
cd "$(dirname "$0")"
OUT="$PWD/out"
cd rita
docker compose up -d clickhouse
for d in "$OUT"/*/; do
  name=$(basename "$d"); db=p_$(echo "$name" | tr -c 'A-Za-z0-9\n' '_' | cut -c1-40)
  ZEEK_LOGS="$d/zeek" docker compose run --rm -T rita import --logs=/tmp/zeek_logs --database="$db" --rolling >/dev/null 2>&1
  docker compose run --rm -T rita view --stdout "$db" 2>/dev/null | tail -n +2 > "$d/rita.csv"
  echo "$name -> $(($(wc -l < "$d/rita.csv") - 1)) RITA rows"
done
