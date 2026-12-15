#!/usr/bin/env python3
"""Join Zeek, Suricata and tshark output per flow and per source entity.

Reads out/<pcap>/{zeek,suricata,tshark}; writes per pcap:
  flows.jsonl     one row per Zeek connection, joined on uid / community_id
  entities.json   one timeline per source address with stage hints
  summary.md      human-readable version, to be checked against the streams
Stage hints are heuristics for a person to confirm, not labels.
"""
import csv, json, statistics, sys
from collections import Counter, defaultdict
from pathlib import Path

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "out"
APP_LOGS = ["dns", "http", "ssl", "ssh", "ftp", "irc", "dhcp", "ntp", "files", "notice", "weird", "smtp"]


def jl(path):
    if not path.exists():
        return
    for line in path.open():
        try:
            yield json.loads(line)
        except ValueError:
            pass


def defang(s):
    return str(s).replace(".", "[.]") if s else s


def periodic(times):
    """True if >=6 starts have low relative jitter between gaps."""
    if len(times) < 6:
        return None
    gaps = [b - a for a, b in zip(times, times[1:]) if b - a > 0]
    if len(gaps) < 5:
        return None
    m = statistics.mean(gaps)
    cv = statistics.pstdev(gaps) / m if m else 9
    return {"mean_gap_s": round(m, 1), "cv": round(cv, 2), "beacon_like": cv < 0.25}


def process(d):
    z, s, t = d / "zeek", d / "suricata", d / "tshark"
    conns = {c["uid"]: c for c in jl(z / "conn.log")}
    by_cid = defaultdict(list)
    for uid, c in conns.items():
        c["app"] = defaultdict(list)
        by_cid[c.get("community_id")].append(uid)
    for name in APP_LOGS:
        for r in jl(z / f"{name}.log"):
            c = conns.get(r.get("uid"))
            if c is not None:
                c["app"][name].append({k: v for k, v in r.items() if k not in ("uid", "ts", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")})
    for c in conns.values():
        c["alerts"] = []
    for e in jl(s / "eve.json"):
        if e.get("event_type") != "alert":
            continue
        for uid in by_cid.get(e.get("community_id"), []):
            a = e["alert"]
            conns[uid]["alerts"].append({"sid": a["signature_id"], "sig": a["signature"], "cat": a["category"], "sev": a["severity"]})
    fp = defaultdict(set)
    if (t / "fingerprints.tsv").exists():
        for line in (t / "fingerprints.tsv").open():
            p = line.rstrip("\n").split("\t") + [""] * 9
            if p[1] and p[3]:
                for kind, val in (("ja3", p[5]), ("sni", p[6]), ("hassh", p[7]), ("hasshServer", p[8])):
                    if val:
                        fp[(p[1], p[3])].add((kind, val))

    rita = defaultdict(list)
    if (d / "rita.csv").exists():
        for r in csv.DictReader((d / "rita.csv").open()):
            rita[r["Source IP"]].append({
                "dst": defang(r["Destination IP"]), "sev": r["Severity"], "beacon": float(r["Beacon Score"] or 0),
                "long_conn": float(r["Long Connection Score"] or 0), "c2_dns": float(r["C2 Over DNS Score"] or 0),
                "conns": int(r["Connection Count"] or 0), "svc": r["Port:Proto:Service"]})

    ents = defaultdict(list)
    with open(d / "flows.jsonl", "w") as f:
        for c in sorted(conns.values(), key=lambda c: c["ts"]):
            c["fingerprints"] = sorted(fp.get((c["id.orig_h"], c["id.resp_h"]), []))
            c["app"] = dict(c["app"])
            f.write(json.dumps(c) + "\n")
            ents[c["id.orig_h"]].append(c)

    report, summary = {}, []
    for src, cs in ents.items():
        failed = [c for c in cs if c.get("conn_state") in ("S0", "REJ", "RSTOS0", "RSTRH")]
        ports = Counter(c["id.resp_port" if "id.resp_port" in c else "id.resp_p"] for c in cs)
        dsts = Counter(c["id.resp_h"] for c in cs)
        sigs = Counter(a["sig"] for c in cs for a in c["alerts"])
        ssh = [r for c in cs for r in c["app"].get("ssh", [])]
        by_dst = defaultdict(list)
        for c in cs:
            by_dst[(c["id.resp_h"], c["id.resp_p"])].append(c["ts"])
        beacons = {f"{defang(h)}:{p}": b for (h, p), ts in by_dst.items() if (b := periodic(sorted(ts))) and b["beacon_like"]}
        stages = []
        if len(failed) >= 10 and len(ports) >= 5:
            stages.append("TA0043 recon: many S0/REJ to varied ports")
        if ssh and sum(1 for r in ssh if r.get("auth_success") is False) >= 3:
            stages.append("TA0006 credential access: repeated SSH auth failures")
        if any(r.get("auth_success") for r in ssh):
            stages.append("TA0001 initial access: SSH auth success")
        if any("files" in c["app"] or "http" in c["app"] for c in cs):
            stages.append("TA0011/TA0002: file or HTTP transfer, check streams")
        if beacons:
            stages.append("TA0011 C2: periodic connections")
        if any("irc" in c["app"] for c in cs):
            stages.append("TA0011 C2: IRC traffic")
        rr = sorted(rita.get(src, []), key=lambda x: -max(x["beacon"], x["long_conn"]))
        if any(x["sev"] in ("High", "Critical") and x["svc"].split(":")[0] != "123" for x in rr):
            stages.append("RITA: High beacon/long-conn (non-NTP), check streams")
        first, last = cs[0]["ts"], cs[-1]["ts"]
        report[src] = {
            "flows": len(cs), "failed_flows": len(failed), "first_ts": first, "last_ts": last,
            "top_dst": {defang(k): v for k, v in dsts.most_common(8)},
            "top_dst_ports": dict(ports.most_common(8)),
            "alert_signatures": dict(sigs.most_common(10)),
            "ssh_software": sorted({str(r.get("client")) + " -> " + str(r.get("server")) for r in ssh}),
            "fingerprints": sorted({f"{k}:{v}" for c in cs for k, v in c["fingerprints"]})[:10],
            "beacon_candidates": beacons,
            "rita_top": rr[:8],
            "stage_hints": stages,
            "evidence_uids": {"failed": [c["uid"] for c in failed[:5]], "alerted": [c["uid"] for c in cs if c["alerts"]][:5]},
        }
    json.dump(report, open(d / "entities.json", "w"), indent=1)

    summary.append(f"# {d.name}\n\n{len(conns)} flows, {len(report)} source entities.\n")
    for src, r in sorted(report.items(), key=lambda kv: -kv[1]["flows"])[:15]:
        summary.append(f"## {defang(src)}  ({r['flows']} flows, {r['failed_flows']} failed/unanswered)\n")
        summary.append(f"- top destinations: {r['top_dst']}\n- top ports: {r['top_dst_ports']}")
        if r["alert_signatures"]:
            summary.append(f"- Suricata: {r['alert_signatures']}")
        if r["fingerprints"]:
            summary.append(f"- fingerprints: {r['fingerprints']}")
        for x in r["rita_top"][:5]:
            summary.append(f"- RITA {x['sev']}: -> {x['dst']} {x['svc']} beacon={x['beacon']:.2f} long={x['long_conn']:.2f} conns={x['conns']}")
        if r["beacon_candidates"]:
            summary.append(f"- beacon-like: {r['beacon_candidates']}")
        summary.append(f"- stage hints: {r['stage_hints'] or 'none'}\n- example uids: {r['evidence_uids']}\n")
    (d / "summary.md").write_text("\n".join(summary))
    print(d.name, len(conns), "flows;", len(report), "entities")


for d in sorted(p for p in OUT.iterdir() if (p / "zeek").is_dir()):
    process(d)
