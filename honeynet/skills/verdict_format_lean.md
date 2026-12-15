# Verdict format (lean)

Reply with a JSON list, one object per cluster. Use only the fields below, nothing else. Keep it short.

Always fill in:
- `entity_id`: copy exactly as given.
- `label`: short name that says what it IS, e.g. "Outbound SSH scanning", "SSH brute force with logins".
- `verdict`: benign, suspicious or malicious.
- `severity`: info, low, medium, high or critical.
- `confidence`: 0 to 1.
- `summary`: 1 or 2 sentences.
- `evidence`: at most 3 short plain strings, each a fact from the data (a count, a share, an auth outcome).
- `behaviours`: list, as many as the data supports.
- `compromise_status`: none, attempted, confirmed or unknown.
  `confirmed` only if there is at least one auth 'success'. Missing data is `unknown`, never `none`.
- `role`: attacker, compromised_host, victim, scanner_or_researcher, benign or unknown.
  A monitored machine scanning outwards is a compromised_host, not an attacker.

Allowed values. Use these exact strings, anything else makes the verdict invalid:
- `behaviours`: port_scan, ssh_scan, ssh_bruteforce, telnet_bruteforce, web_scan, exploit_attempt, login_success, command_execution, file_download, malware_drop, c2_irc, c2_http, beaconing, reconnect_loop, ddos_tasking, ddos_traffic, dns_tunnelling, lateral_movement, exfiltration, normal_service, unknown_encrypted_channel
If no value fits, leave it out.

Rules:
- Base everything only on the data given. If a number is not in the data, do not write it.
- "Unknown" outcome fields mean the pipeline did not capture them. They are not evidence that nothing happened.
- The code fills in everything else (`source`, `model`, `entity_type`, `direction`, times, counts, `members`). Do not set them.
