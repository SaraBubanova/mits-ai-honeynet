# Cowrie part

Turns Cowrie honeypot logs into `cowrie.json`, with two parts:
- `summary`: totals and top lists for the whole period (countries, top attackers, campaigns,
  bots vs script kiddies, who got in, proxy use, ...). Counted in code; this is the part an
  LLM report should read.
- `verdicts`: one entry per attacker IP that did more than connect. Based on PCAP's
  `honeynet/schemas/verdict.schema.json`, plus Cowrie fields: country, abuse_score, skill,
  days_active, median_session_seconds, proxy_requests.

## Run it
1. Put the Cowrie logs (`cowrie.json*`, plain or `.gz`) in `logs/cowrie/` (git-ignored).
2. Put `ABUSEIPDB_KEY=...` in `.env` in the repo root.
3. From the repo root: `python3 honeynet/pipeline/cowrie/run_cowrie.py`
4. Output: `honeynet/pipeline/cowrie/results/cowrie.json` (git-ignored, contains IPs: never commit it).

Other folders: `python3 honeynet/pipeline/cowrie/run_cowrie.py <logs folder> <output folder>`

## What it does
1. Connections: every IP's visits, SSH tool, hassh, logins, session length, Telnet exploits, proxy requests
2. Bot rules (Jesus's, with two fixes) and LogPrécis attack stages, for IPs that typed commands
3. AbuseIPDB score and country, for every IP that did more than connect (if more than 900, only the most important ones)
4. Summary and verdicts: written to `cowrie.json`

## Good to know
- AbuseIPDB free plan = 1,000 lookups a day. If the run prints a warning, run it again the next
  day: the cache (`~/.cache/honeynet/`, or `ABUSEIPDB_CACHE` if set) keeps what is done.
- IPs that only connected are counted in the summary but get no verdict.
- For IPs with one or two sessions, the bot rules cannot detect automation, so "script_kiddie"
  or "intermediate" there means "not enough behavioural evidence", not "human".
- LogPrécis attack stages were checked by hand on 15 scripts: the main stage was right in 14 of 15,
  but extra or missing secondary stages happen, so treat stages as a strong indication, not exact.
- Country is where the IP is registered, not necessarily where the attacker is.
- Campaigns are IPs sharing a rare SSH fingerprint (2 to 20 IPs): a strong hint, not proof, of one actor.
