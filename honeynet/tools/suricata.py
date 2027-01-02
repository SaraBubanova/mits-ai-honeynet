"""
eve.json (streamed) -> alert filter -> aggregate (+CVEs) -> summary -> Ollama verdict
Output: honeynet/results/verdicts/suricata.json (overwritten each run)
        honeynet/results/events/suricata.csv  one row per rule per connection, with times and the
        attacker's source port, for honeynet/steps/correlate.py (all IPs; never sent to the model)

Usage:
    python tools/suricata_pipeline.py /path/to/eve.json
    python tools/suricata_pipeline.py eve.json --model qwen3:8b --out /other/path.json
    python suricata_pipeline.py eve.json --no-llm          # summary only
Requires: pip install requests   (optional: orjson for ~3x faster parsing)
"""
import argparse
import csv
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime

import requests

try:
    import orjson
    loads = orjson.loads
except ImportError:  # fallback, slower
    loads = json.loads

OLLAMA_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen3:8b"  # change to whatever `ollama list` shows
# Script lives in honeynet/tools/, so the project root is one level up.
# >>> To change where the result is written, edit DEFAULT_OUT below (or pass --out). <<<
HONEYNET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(HONEYNET_ROOT, "results", "verdicts", "suricata.json")
DEFAULT_EVENTS = os.path.join(HONEYNET_ROOT, "results", "events", "suricata.csv")
# Same columns as EVENT_COLUMNS in honeynet/steps/correlate.py (tests/test_correlate.py checks this).
EVENT_COLUMNS = ["source", "src_ip", "start", "end", "kind", "label",
                 "src_port", "dest_port", "count", "ref", "direction", "answered"]

TOP_N = 30  # how many entries of each ranking go into the summary / LLM prompt

# ---------------------------------------------------------------------------
# Rule catalogue: gives the LLM context on what each custom SID means.
# Suricata already applied the rules; we only need their *meaning* here.
# ---------------------------------------------------------------------------
RULE_CATALOGUE = {
    9000001: "ICMP echo request (ping / host discovery)",
    1000001: "HTTP GET request (generic web traffic to honeypot)",
    9000090: "HTTP POST request (generic)",
    1000003: "SeaTel VSAT web UI: GET /Login.html (login page access / recon)",
    1000002: "SeaTel VSAT web UI: POST /Login.html (login attempt / credential guessing)",
    1000022: "Cowrie SSH: TCP SYN to port 22 (connection attempt)",
    1000024: "Cowrie SSH: established session to port 22 (once per flow)",
    1000026: "Cowrie SSH: >=5 SYNs from one source in 60s (brute-force/scan behaviour)",
    1000023: "Cowrie Telnet: TCP SYN to port 23 (connection attempt)",
    1000025: "Cowrie Telnet: established session to port 23 (once per flow)",
    1000027: "Cowrie Telnet: >=5 SYNs from one source in 60s (brute-force/scan behaviour)",
}

CVE_RE = re.compile(r"CVE[-_](\d{4})[-_](\d{4,})", re.IGNORECASE)
CVE_META_RE = re.compile(r"(\d{4})[_-](\d{4,})")

QUICK_MATCH = (b'"event_type":"alert"', b'"event_type": "alert"')


# ---------------------------------------------------------------------------
# Step 1-2: stream eve.json, keep alerts, aggregate
# ---------------------------------------------------------------------------
class Aggregator:
    def __init__(self):
        self.total_alerts = 0
        self.first_ts = None
        self.last_ts = None
        self.by_sid = Counter()
        self.sig_names = {}
        self.by_severity = Counter()
        self.by_category = Counter()
        self.by_dest_port = Counter()
        self.by_proto = Counter()
        self.by_hour = Counter()
        self.uris = Counter()
        self.user_agents = Counter()
        self.seatel_login_attempts = Counter()  # src_ip -> POST /Login.html count
        self.ips = defaultdict(lambda: {"count": 0, "first": None, "last": None,
                                        "sids": set(), "ports": set()})
        self.cves = defaultdict(lambda: {"count": 0, "signatures": set(),
                                         "src_ips": Counter(), "dest_ports": set()})
        self.events = {}  # (flow, sid) -> one event row: a rule that fired on one connection

    @staticmethod
    def extract_cves(alert):
        found = set()
        for m in CVE_RE.finditer(alert.get("signature", "") or ""):
            found.add(f"CVE-{m.group(1)}-{m.group(2)}")
        meta = alert.get("metadata") or {}
        for v in meta.get("cve", []) or []:
            m = CVE_META_RE.search(str(v))
            if m:
                found.add(f"CVE-{m.group(1)}-{m.group(2)}")
        for ref in alert.get("references", []) or []:
            for m in CVE_RE.finditer(str(ref)):
                found.add(f"CVE-{m.group(1)}-{m.group(2)}")
        return found

    def add(self, ev):
        a = ev.get("alert") or {}
        ts = ev.get("timestamp", "")
        src = ev.get("src_ip", "?")
        dport = ev.get("dest_port")
        sid = a.get("signature_id")

        self.total_alerts += 1
        if ts:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts
            self.by_hour[ts[:13]] += 1

        self.by_sid[sid] += 1
        self.sig_names[sid] = a.get("signature", "")
        self.by_severity[a.get("severity")] += 1
        self.by_category[a.get("category", "")] += 1
        self.by_proto[ev.get("proto", "?")] += 1
        if dport is not None:
            self.by_dest_port[dport] += 1

        ip = self.ips[src]
        ip["count"] += 1
        ip["first"] = ip["first"] or ts
        ip["last"] = ts or ip["last"]
        ip["sids"].add(sid)
        if len(ip["ports"]) < 50:
            ip["ports"].add(dport)

        http = ev.get("http")
        if http:
            if http.get("url"):
                self.uris[http["url"][:200]] += 1
            if http.get("http_user_agent"):
                self.user_agents[http["http_user_agent"][:200]] += 1
        if sid == 1000002:
            self.seatel_login_attempts[src] += 1
        self.add_event(ev, a, src, dport, sid, ts)

        for cve in self.extract_cves(a):
            c = self.cves[cve]
            c["count"] += 1
            c["signatures"].add(a.get("signature", ""))
            c["src_ips"][src] += 1
            if dport is not None and len(c["dest_ports"]) < 20:
                c["dest_ports"].add(dport)


    def add_event(self, ev, a, src, dport, sid, ts):
        """One row per rule per connection. flow_id is Suricata's own id for a connection."""
        flow = ev.get("flow_id") or (src, ev.get("src_port"), dport)
        row = self.events.get((flow, sid))
        if row is None:
            self.events[(flow, sid)] = {
                "source": "suricata", "src_ip": src, "start": ts, "end": ts, "kind": "alert",
                "label": a.get("signature", ""), "src_port": ev.get("src_port"), "dest_port": dport,
                "count": 1, "ref": sid, "direction": "", "answered": ""}
            return
        row["count"] += 1
        if ts and (not row["start"] or ts < row["start"]):
            row["start"] = ts
        if ts and ts > row["end"]:
            row["end"] = ts


def write_events(agg, path):
    """All event rows, in time order. Contains IPs: never commit it."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
        writer.writeheader()
        writer.writerows(sorted(agg.events.values(), key=lambda r: r["start"] or ""))
    return len(agg.events)


def stream_alerts(path, agg, progress_every=2_000_000):
    size = os.path.getsize(path)
    lines = bad = 0
    t0 = time.time()
    with open(path, "rb") as f:
        for line in f:
            lines += 1
            if lines % progress_every == 0:
                pct = f.tell() / size * 100
                print(f"  {lines:,} lines | {pct:5.1f}% | {agg.total_alerts:,} alerts "
                      f"| {time.time() - t0:.0f}s", file=sys.stderr)
            # cheap byte check avoids JSON-parsing flow/dns/stats/etc. events
            if not any(q in line for q in QUICK_MATCH):
                continue
            try:
                ev = loads(line)
            except Exception:
                bad += 1
                continue
            if ev.get("event_type") == "alert":
                agg.add(ev)
    return lines, bad


# ---------------------------------------------------------------------------
# Step 3: build the compact summary
# ---------------------------------------------------------------------------
def build_summary(agg, lines, bad, src_file):
    top = lambda c, n=TOP_N: [{"key": k, "count": v} for k, v in c.most_common(n)]

    top_ips = sorted(agg.ips.items(), key=lambda kv: kv[1]["count"], reverse=True)[:TOP_N]
    cves = sorted(agg.cves.items(), key=lambda kv: kv[1]["count"], reverse=True)[:TOP_N]

    return {
        "source_file": os.path.abspath(src_file),
        "lines_read": lines,
        "unparseable_lines": bad,
        "total_alerts": agg.total_alerts,
        "unique_source_ips": len(agg.ips),
        "time_range": {"first": agg.first_ts, "last": agg.last_ts},
        "alerts_by_signature": [
            {"sid": sid, "count": n,
             "signature": agg.sig_names.get(sid, ""),
             "meaning": RULE_CATALOGUE.get(sid, "unknown / not in catalogue")}
            for sid, n in agg.by_sid.most_common(TOP_N)
        ],
        "alerts_by_severity": {str(k): v for k, v in agg.by_severity.items()},
        "alerts_by_category": top(agg.by_category),
        "alerts_by_proto": top(agg.by_proto),
        "top_dest_ports": top(agg.by_dest_port),
        "alerts_per_hour": dict(sorted(agg.by_hour.items())),
        "top_source_ips": [
            {"ip": ip, "alerts": d["count"], "first_seen": d["first"], "last_seen": d["last"],
             "sids": sorted(s for s in d["sids"] if s is not None),
             "dest_ports": sorted(p for p in d["ports"] if p is not None)[:15]}
            for ip, d in top_ips
        ],
        "top_http_uris": top(agg.uris),
        "top_user_agents": top(agg.user_agents),
        "seatel_login_attempts_by_ip": top(agg.seatel_login_attempts, 10),
        "cves": [
            {"cve": cve, "alerts": d["count"], "signatures": sorted(d["signatures"])[:5],
             "top_src_ips": [ip for ip, _ in d["src_ips"].most_common(5)],
             "dest_ports": sorted(d["dest_ports"])}
            for cve, d in cves
        ],
        "total_unique_cves": len(agg.cves),
    }


# ---------------------------------------------------------------------------
# Step 4: LLM verdict via Ollama
# ---------------------------------------------------------------------------
SYSTEM_PROMPT = """You are a SOC analyst reviewing Suricata alert statistics from HONEYSHIP, \
a maritime honeypot (fake SeaTel VSAT web UI, Cowrie SSH/Telnet). ALL traffic to it is \
unsolicited by design, so volume alone is not an incident; judge by behaviour \
(brute force, credential guessing, exploit attempts, CVEs, persistence of sources).
Respond ONLY with JSON matching this schema:
{
  "overall_verdict": "benign_noise" | "suspicious" | "malicious",
  "risk_score": <0-100>,
  "confidence": "low" | "medium" | "high",
  "executive_summary": "<2-4 sentences>",
  "key_findings": ["..."],
  "notable_sources": [{"ip": "...", "assessment": "...", "reason": "..."}],
  "cve_assessment": [{"cve": "...", "relevance": "...", "note": "..."}],
  "recommended_actions": ["..."]
}
Use only the data provided. Do not invent IPs, CVEs, or counts."""


def ask_llm(summary, model, host, num_ctx, timeout):
    payload = {
        "model": model,
        "stream": False,
        "format": "json",
        "think": False,  # skip qwen3 reasoning block; remove if your ollama rejects it
        "options": {"temperature": 0.1, "num_ctx": num_ctx},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Suricata summary:\n" + json.dumps(summary, indent=1)},
        ],
    }
    r = requests.post(f"{host}/api/chat", json=payload, timeout=timeout)
    r.raise_for_status()
    content = r.json()["message"]["content"]
    # strip any <think> block just in case
    content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip()
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        return {"parse_error": True, "raw_response": content}


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Suricata eve.json -> LLM verdict summary")
    ap.add_argument("eve", help="path to eve.json")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--host", default=OLLAMA_URL)
    ap.add_argument("--out", default=DEFAULT_OUT,
                    help=f"output file (default: {DEFAULT_OUT})")
    ap.add_argument("--events", default=DEFAULT_EVENTS,
                    help=f"events file for the correlator (default: {DEFAULT_EVENTS})")
    ap.add_argument("--num-ctx", type=int, default=16384)
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--no-llm", action="store_true", help="only produce the aggregated summary")
    args = ap.parse_args()

    print(f"[1/3] Streaming {args.eve} ...", file=sys.stderr)
    agg = Aggregator()
    lines, bad = stream_alerts(args.eve, agg)

    print(f"[2/3] Building summary ({agg.total_alerts:,} alerts)...", file=sys.stderr)
    summary = build_summary(agg, lines, bad, args.eve)
    n_events = write_events(agg, args.events)
    print(f"  {n_events:,} events -> {args.events}", file=sys.stderr)

    verdict = None
    if not args.no_llm:
        print(f"[3/3] Asking {args.model} for a verdict ...", file=sys.stderr)
        try:
            verdict = ask_llm(summary, args.model, args.host, args.num_ctx, args.timeout)
        except Exception as e:
            verdict = {"error": f"LLM call failed: {e}"}
            print(f"  LLM error: {e}", file=sys.stderr)

    out_path = args.out
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        json.dump({
            "generated_at": datetime.now().isoformat(),
            "model": None if args.no_llm else args.model,
            "summary": summary,
            "verdict": verdict,
        }, f, indent=2, default=str)
    print(f"Done -> {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()