#!/usr/bin/env python3
"""Dump the text of TCP streams (tshark follow) for given Zeek uids, for human review.

Usage: python3 -I dump_streams.py <pcap> <out/<pcap-stem> dir> uid [uid ...]
Writes <dir>/streams/<uid>.txt. Output is text only; nothing is executed.
Addresses inside the files are NOT defanged, so defang before pasting into notes.
"""
import json, subprocess, sys
from pathlib import Path

pcap, d, uids = sys.argv[1], Path(sys.argv[2]), set(sys.argv[3:])
(d / "streams").mkdir(exist_ok=True)
for line in (d / "flows.jsonl").open():
    c = json.loads(line)
    if c["uid"] not in uids or c["proto"] != "tcp":
        continue
    a, b = f'{c["id.orig_h"]},{c["id.orig_p"]}', f'{c["id.resp_h"]},{c["id.resp_p"]}'
    filt = f'ip.addr=={c["id.orig_h"]} && tcp.port=={c["id.orig_p"]} && ip.addr=={c["id.resp_h"]} && tcp.port=={c["id.resp_p"]}'
    # find stream index, then follow it
    idx = subprocess.run(["tshark", "-r", pcap, "-Y", filt, "-T", "fields", "-e", "tcp.stream"],
                         capture_output=True, text=True).stdout.split()[:1]
    idx = idx[0] if idx else ""
    if not idx:
        print(c["uid"], "stream not found"); continue
    out = subprocess.run(["tshark", "-r", pcap, "-q", "-z", f"follow,tcp,ascii,{idx}"], capture_output=True, text=True).stdout
    hdr = f'# uid={c["uid"]} {a} -> {b} state={c["conn_state"]} alerts={[x["sig"] for x in c["alerts"]]}\n'
    (d / "streams" / f'{c["uid"]}.txt').write_text(hdr + out)
    print(c["uid"], "->", len(out), "bytes")
