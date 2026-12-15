# Small pcap set: tool results and stream review

Tools: Zeek 9.0.0, Suricata 8.0.7 (ET Open), tshark, RITA 5.1.2, joined by Community ID / uid.
All addresses are defanged. Labels are proposals from reading the streams; a person should still confirm them.
Reproduce: `run_tools.py`, `run_rita.sh`, `build_timelines.py`, `dump_streams.py` (stream texts in `out/<pcap>/streams/`).

## 2018-05-21_capture: compromised host running a Muhstik bot, outbound SSH scanning
Entity: 192[.]168[.]2[.]5 (155k flows). Suggested label: malicious / botnet member.
1. C2 (TA0011): Muhstik IRC check-in on port 2407 to 54[.]39[.]23[.]28, 111[.]230[.]241[.]23 and 51[.]38[.]81[.]99.
   uids CPAeaJJ2hEXQqyFP8, CpjWPU2kXTn3JRiqf, ChiNXs1LNOjZWcLWD6, CsOkx5XupvfROdDj, CPw35w2NKRWuSx7GPl, CLv4i3yrSmq047SK8.
   Stream: `USER muhstik localhost localhost :muhstik-11052018`, nick `A5|1|...`.
   Suricata: ET MALWARE ELF/Muhstik CnC Checkin and Botnet CnC Activity.
2. Tasking: channel topic `ssh / mips / arm`; operator sends `!* SSH <n> 100 60 <ip>/.x ...` in CLv4i3yrSmq047SK8 (the bot was told to run SSH attacks).
3. Scanning (TA0043/TA0006): about 131k connections to port 22 on hundreds of hosts, with 5.4k Zeek SSH auth failures.
   Suricata: ET SCAN Potential SSH Scan OUTBOUND (about 99k hits). Client banner `SSH-2.0-libssh-0.5.2`.
4. Successful logins (TA0001): 41 auth_success flows to 31[.]145[.]9[.]194 (server banner SSH-2.0-NetScreen),
   e.g. CzIMmJ16zR8uwsxhJ8, C0k2E36f1uvZPrEw9; plus 1 to 182[.]69[.]18[.]77.
5. Not a beacon: 200[.]168[.]87[.]203:59353, 23,295 unanswered SYNs, one about every 7 s for about 36 h
   (RITA beacon 0.92). No payload; it looks like a dead callback or probe target.
6. Noise: NTP to 4 servers is scored as a beacon by RITA. It is normal polling.
Zeek's `direction` is OUTBOUND for the SSH flows, so the honeypot host is the attacker here.
SSH payloads are encrypted, so what happened after login cannot be seen in this pcap.

## 2018-12-21 ...195.irc: IoT bot waiting for DDoS orders
Entity: 192[.]168[.]1[.]195, all flows to 185[.]244[.]25[.]235:6667. Suggested label: malicious / botnet member.
- 6,706 flows: 5,065 S0 (reconnect attempts about every 7 s while the C2 is down), 1,641 with data.
- Streams Ca40Wo2iCP9TvTS7Qf and Cs4wlE3GrP5jpgot7h: nick `[ARM4T|<random>]`, `USER <random> localhost localhost`,
  joins ##Summit on an UnrealIRCd 3.2.10.6 server.
- Operator commands seen: `!* TCP <victim> <port> ... syn` and `!* XMAS <victim> ...` (DDoS flood tasking).
- RITA: High (beacon 0.66, long-connection 0.8). Suricata: ET CHAT IRC alerts only, no malware signature.
  So the label rests on the stream, not on Suricata.
- Not observed: whether the bot actually sent the floods (only the C2 channel is in the pcap).

## 2018-10-02 ...103 and 2018-10-03 ...113: mostly benign traffic, one unexplained channel
- Mostly NTP and DNS. Only Suricata alert: TCP invalid checksum (capture artefact). NTP beacon scores are polling.
- Unexplained: both hosts keep a roughly 24 h connection to 66[.]85[.]157[.]90:443 (e.g. CIA2eq4dCEZiq0H8V8, CeWi3v1xj433XTzZBk, Ci9ReW3AWQSUbnIJHk).
  - It is not TLS: tshark sees no handshake and the payload is high-entropy from the first byte.
  - Orig and resp bytes are equal (about 18 KB each), with 37-byte records both ways, like a keepalive tunnel.
  - Before it opens, the host retries about 6 SYNs at 2-3 s intervals (S0).
  - No Suricata hit and no DNS name. Could be a VPN, relay or P2P channel; the pcap cannot say which.
  - Label: unconfirmed. Without more context (what the device is), treat as "suspicious, needs a human decision".
