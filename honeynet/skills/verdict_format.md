# Verdict format

Schema: `../schemas/verdict.schema.json`. Reply with a JSON list, one object per entity worth reporting.

Required (always fill in):
- `entity_id`, `label` (short name, say what it IS, e.g. "Compromised host: Muhstik bot scanning SSH", not just "SSH scanning"),
  `severity`, `confidence` (0 to 1), `summary` (2-4 sentences), `evidence`.

Strongly preferred:
- `verdict`: benign, suspicious or malicious.
- `role`: attacker, compromised_host, victim, scanner_or_researcher, benign or unknown. Check traffic direction:
  a monitored machine scanning outwards is a compromised_host, not an attacker.
- `behaviours`: pick from the allowed values below, as many as the data supports.
- `compromise_status`: none, attempted, confirmed or unknown.
  Use `confirmed` only with evidence (a successful login, a download, a C2 check-in). Use `unknown` when the data
  cannot tell. Missing or unparsed data is `unknown`, never `none`.
- `evidence`: objects `{claim, tool, ref, strength}`. `ref` holds the Zeek uids, Community IDs or signature ids
  that a reviewer can look up. Only cite ids that appear in the data you were given.
- `stages`: attack steps in time order with an ATT&CK tactic id each.
- `data_gaps`: what you could not see. Say so rather than guess.

Allowed values. Use these exact strings, nothing else (anything else makes the verdict invalid):
- `verdict`: benign, suspicious, malicious
- `severity`: info, low, medium, high, critical
- `role`: attacker, compromised_host, victim, scanner_or_researcher, benign, unknown
- `direction`: inbound, outbound, both, unknown
- `compromise_status`: none, attempted, confirmed, unknown
- `behaviours` (list): port_scan, ssh_scan, ssh_bruteforce, telnet_bruteforce, web_scan, exploit_attempt, login_success, command_execution, file_download, malware_drop, c2_irc, c2_http, beaconing, reconnect_loop, ddos_tasking, ddos_traffic, dns_tunnelling, lateral_movement, exfiltration, normal_service, unknown_encrypted_channel
- `evidence[].tool`: zeek, suricata, tshark, rita, nfstream, cowrie, manual
- `evidence[].strength`: weak, moderate, strong
- `indicators[].type`: ip, domain, port, url, hash, ja3, hassh, ssh_banner, user_agent, suricata_sid, irc_channel, other
- `stages[].tactic`: an ATT&CK tactic id such as TA0043, TA0006, TA0001, TA0011
If nothing in a list fits, leave it out and describe it in the summary instead of making up a value.

Rules:
- Base everything only on the data given. If a number is not in the data, do not write it.
- "Unknown" outcome fields mean the pipeline did not capture them. They are not evidence that nothing happened.
- Defang IPs and domains in `indicators` and in text.
- The code fills in `source`, `model`, `entity_type`, `first_seen`, `last_seen`, `event_count`, `members`,
  `direction`, `compromise_status` and `indicators`, and adds the counts to `evidence` and the general gaps to
  `data_gaps`. Do not set or repeat them: add only what you conclude beyond them.
- An entity may be a cluster of flows that behave alike, not an address. Copy `entity_id` exactly as given and judge the behaviour.
