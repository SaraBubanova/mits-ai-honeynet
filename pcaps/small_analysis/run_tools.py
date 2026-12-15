#!/usr/bin/env python3
"""Run Zeek, Suricata (ET Open) and tshark over every pcap in a folder.

Usage: python3 run_tools.py [pcap_dir] [out_dir]
Passive analysis only: nothing in the pcaps is executed or extracted.
Each pcap gets out_dir/<pcap-stem>/{zeek,suricata,tshark}/.
"""
import re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PCAP_DIR = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "pcap_splitter_script/pcaps/small"
OUT_DIR = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "out"
SURICATA_YAML = Path("/opt/homebrew/etc/suricata/suricata.yaml")
RULES = Path("/opt/homebrew/var/lib/suricata/rules/suricata.rules")


def run(cmd, cwd=None, stdout=None):
    print("  $", " ".join(map(str, cmd)), flush=True)
    r = subprocess.run(cmd, cwd=cwd, stdout=stdout, stderr=subprocess.PIPE, text=True)
    if r.returncode:
        print("   !! exit", r.returncode, r.stderr[-400:])
    return r


def zeek(pcap, out):
    out.mkdir(parents=True, exist_ok=True)
    run(["zeek", "-C", "-r", str(pcap), "LogAscii::use_json=T",
         "policy/protocols/conn/community-id-logging",
         "policy/protocols/ssh/software", "policy/frameworks/notice/community-id"], cwd=out)


def suricata(pcap, out):
    out.mkdir(parents=True, exist_ok=True)
    yaml = SURICATA_YAML.read_text()
    yaml = re.sub(r"community-id:\s*false", "community-id: true", yaml)
    # point at the ET Open rules and the stock config dir
    yaml = re.sub(r"default-rule-path:.*", f"default-rule-path: {RULES.parent}", yaml)
    yaml = re.sub(r"(?m)^(rule-files:\n)(?:\s+-.*\n)+", r"\1  - suricata.rules\n", yaml)
    cfg = out / "suricata.yaml"
    cfg.write_text(yaml)
    run(["suricata", "-c", str(cfg), "-r", str(pcap), "-k", "none", "-l", str(out)])


def tshark(pcap, out):
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "protocol_hierarchy.txt", "w") as f:
        run(["tshark", "-r", str(pcap), "-q", "-z", "io,phs"], stdout=f)
    with open(out / "conversations_tcp.txt", "w") as f:
        run(["tshark", "-r", str(pcap), "-q", "-z", "conv,tcp"], stdout=f)
    with open(out / "conversations_udp.txt", "w") as f:
        run(["tshark", "-r", str(pcap), "-q", "-z", "conv,udp"], stdout=f)
    # JA3 / HASSH are not built into Zeek: take them from tshark
    with open(out / "fingerprints.tsv", "w") as f:
        run(["tshark", "-r", str(pcap), "-Y", "tls.handshake.type==1 || ssh.kex.hassh",
             "-T", "fields", "-E", "separator=/t", "-e", "frame.time_epoch",
             "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport",
             "-e", "tls.handshake.ja3", "-e", "tls.handshake.extensions_server_name",
             "-e", "ssh.kex.hassh", "-e", "ssh.kex.hasshserver"], stdout=f)


def main():
    pcaps = sorted(PCAP_DIR.glob("*.pcap"))
    print(f"{len(pcaps)} pcaps in {PCAP_DIR}")
    for p in pcaps:
        print(f"== {p.name}", flush=True)
        base = OUT_DIR / p.stem
        zeek(p, base / "zeek")
        suricata(p, base / "suricata")
        tshark(p, base / "tshark")


if __name__ == "__main__":
    main()
