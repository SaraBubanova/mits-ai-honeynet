# Verdict format

Reply with a JSON list, one object per cluster. Write only the fields below: the code fills in everything else
(the counts, times, direction, compromise status, indicators and the general data gaps) after your reply.

Always fill in:
- `entity_id`: copy exactly as given.
- `label`: short name that says what it IS, e.g. "Compromised host: Muhstik bot scanning SSH", not just "SSH scanning".
- `verdict`: benign, suspicious or malicious.
- `severity`: info, low, medium, high or critical.
- `confidence`: 0 to 1.
- `role`: attacker, compromised_host, victim, scanner_or_researcher, benign or unknown. Check the direction:
  a monitored machine scanning outwards is a compromised_host, not an attacker.
- `summary`: 2 to 4 sentences.

Fill in when the data supports it:
- `behaviours`: list, from the allowed values below.
- `evidence`: objects `{claim, tool, strength}` with what you conclude from the data: a pattern, a comparison with
  the port's typical flow, a telling banner, user agent or URI. Do not restate the cluster's flow, source,
  destination or SSH login counts: the code already lists those.
- `stages`: attack steps in time order, each `{tactic, description}`: an ATT&CK tactic id and what happened.
- `data_gaps`: what you could not see about this cluster in particular. Leave out the general limits of the data
  (no payloads, IDS alerts or host telemetry, encrypted SSH, other ports, unknown login outcomes): the code adds those.

Allowed values. Use these exact strings, nothing else (anything else makes the verdict invalid):
- `verdict`: benign, suspicious, malicious
- `severity`: info, low, medium, high, critical
- `role`: attacker, compromised_host, victim, scanner_or_researcher, benign, unknown
- `behaviours`: port_scan, ssh_scan, ssh_bruteforce, telnet_bruteforce, web_scan, exploit_attempt, login_success, command_execution, file_download, malware_drop, c2_irc, c2_http, beaconing, reconnect_loop, ddos_tasking, ddos_traffic, dns_tunnelling, lateral_movement, exfiltration, normal_service, unknown_encrypted_channel
- `evidence[].tool`: nfstream (flow statistics) or zeek (ssh/http fields)
- `evidence[].strength`: weak, moderate, strong
- `stages[].tactic`: an ATT&CK tactic id such as TA0043, TA0006, TA0001, TA0011
If nothing in a list fits, leave it out and describe it in the summary instead of making up a value.

Rules:
- Base everything only on the data given. If a number is not in the data, do not write it.
- "Unknown" outcome fields mean the pipeline did not capture them. They are not evidence that nothing happened.
- A cluster is a group of flows that behave alike, not an address. Judge the behaviour.
