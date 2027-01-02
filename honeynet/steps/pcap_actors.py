"""Step: one row per (source address, cluster), so PCAP can be joined with Cowrie and Suricata.

Input:  <results>/pcap/results/clustered_port_{22,80}.csv   (written by pcap_cluster)
        <results>/pcap/results/sorted_csv_port_23.csv      (Telnet flows: not clustered, only written as events)
Output: <results>/verdicts/pcap_actors.csv   (next to pcap.json)
        <results>/events/pcap.csv            one row per flow (SSH, Telnet, HTTP), for correlate.py

Why: a verdict judges a group of flows and only lists its top source addresses, with no per-address times.
Joining with sources that work per IP (Cowrie, Suricata) needs to know who did what, when. This table says it:
for each source address and each cluster it appears in, when it was active and how many flows, destinations and
ports were involved. entity_id matches the PCAP verdicts, so the cluster's label, stages and behaviours can be
looked up in verdicts/pcap.json.

This is made by the code from the flow tables. The model never sees it, so it can hold addresses.
"""
import csv
import ipaddress
import logging
from datetime import UTC, datetime

import pandas as pd

from ..config import MissingInput
from .correlate import EVENT_COLUMNS
from .pcap_cluster import PORT_CONFIG, find_flow_file

NAME = "pcap_actors"
log = logging.getLogger("honeynet")

EVENT_PORTS = {22: "SSH", 23: "Telnet", 80: "HTTP"}     # flows written as events; Telnet is not clustered
FLOW_COLUMNS = ["src_ip", "src_port", "dst_ip", "dst_port", "bidirectional_first_seen_ms",
                "bidirectional_last_seen_ms", "bidirectional_packets", "dst2src_packets", "cluster"]
TOP_PORTS = 5
TOP_DESTINATIONS = 3


def _iso(ms):
    return datetime.fromtimestamp(float(ms) / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def entity_id(port, label):
    """Same ids as pcap_verdict, so rows can be matched to verdicts."""
    return f"port{port}_cluster{label:02d}" if label >= 0 else f"port{port}_unclustered"


def _private(address):
    try:
        return ipaddress.ip_address(address).is_private
    except ValueError:
        return None


def _direction(src, destinations):
    """outbound / inbound / internal / mixed / unknown, from private versus public addresses (a rough hint)."""
    s = _private(src)
    flags = [f for f in (_private(d) for d in destinations) if f is not None]
    if s is None or not flags:
        return "unknown"
    share = sum(flags) / len(flags)     # share of destinations that are private
    if s and share <= 0.1:
        return "outbound"
    if not s and share >= 0.9:
        return "inbound"
    if s and share >= 0.9:
        return "internal"
    return "mixed"


def actor_rows(df, port):
    """One dict per (src_ip, cluster) of one port's clustered flow table."""
    rows = []
    has_auth = "auth_success" in df
    for (src, label), g in df.groupby(["src_ip", "cluster"], sort=False):
        destinations = g["dst_ip"].dropna().unique()
        row = {
            "port": port,
            "entity_id": entity_id(port, int(label)),
            "cluster": int(label),
            "src_ip": src,
            "flows": len(g),
            "first_seen": _iso(g["bidirectional_first_seen_ms"].min()),
            "last_seen": _iso(g["bidirectional_last_seen_ms"].max()),
            "distinct_dst_ips": len(destinations),
            "top_dst_ips": ";".join(f"{k}:{v}" for k, v in g["dst_ip"].value_counts().head(TOP_DESTINATIONS).items()),
            "dst_ports": ";".join(f"{k}:{v}" for k, v in g["dst_port"].value_counts().head(TOP_PORTS).items()),
            "unanswered_flows": int((g["dst2src_packets"] == 0).sum()) if "dst2src_packets" in g else None,
            "direction_hint": _direction(src, destinations),
        }
        if has_auth:
            outcomes = g["auth_success"].value_counts()
            row["ssh_success"] = int(outcomes.get("success", 0))
            row["ssh_failed"] = int(outcomes.get("failed", 0))
            row["ssh_unknown"] = int(outcomes.get("unknown", 0))
            row["no_ssh_record"] = int(g["auth_success"].isna().sum())
        rows.append(row)
    return rows


def flow_event_rows(df, port):
    """One event per flow (columns: correlate.EVENT_COLUMNS).

    Each carries the attacker's source port and the flow's times, so correlate.py can find the same connection
    in Cowrie and Suricata. ref is the cluster's entity_id, so correlate.py can take the cluster's label from
    pcap.json (the verdicts are written after this step); flows of a port that is not clustered get port<N>_flows.
    """
    clustered = "cluster" in df
    for r in df.to_dict("records"):
        cluster = r.get("cluster") if clustered else None
        answered = r.get("dst2src_packets")
        yield {"source": "pcap", "src_ip": r["src_ip"],
               "start": _iso(r["bidirectional_first_seen_ms"]), "end": _iso(r["bidirectional_last_seen_ms"]),
               "kind": "flow", "label": f"{EVENT_PORTS[port]} flow",
               "src_port": r["src_port"], "dest_port": r["dst_port"], "count": r["bidirectional_packets"],
               "ref": entity_id(port, int(cluster)) if pd.notna(cluster) else f"port{port}_flows",
               "direction": _direction(r["src_ip"], [r["dst_ip"]]),
               "answered": "" if pd.isna(answered) else ("yes" if answered > 0 else "no")}


def write_flow_events(results, path):
    """events/pcap.csv from the clustered tables, or the plain flow table for a port that is not clustered."""
    path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
        writer.writeheader()
        for port in EVENT_PORTS:
            source = results / f"clustered_port_{port}.csv"
            source = source if source.exists() else find_flow_file(results, port)
            if source is None:
                continue
            df = pd.read_csv(source, usecols=lambda c: c in FLOW_COLUMNS, low_memory=False)
            for row in flow_event_rows(df, port):
                writer.writerow(row)
                written += 1
    return written


def run(cfg):
    results = cfg.results_dir / "pcap" / "results"
    rows = []
    for port in PORT_CONFIG:
        path = results / f"clustered_port_{port}.csv"
        if not path.exists():
            continue
        df = pd.read_csv(path, low_memory=False)
        if len(df):
            rows.extend(actor_rows(df, port))
    if not rows:
        raise MissingInput(f"no clustered flow tables in {results}. Run pcap_cluster first.")
    # grouped by verdict, so all sources of one cluster sit together, busiest first
    table = pd.DataFrame(rows).sort_values(["entity_id", "flows"], ascending=[True, False], kind="stable")
    out_dir = cfg.results_dir / "verdicts"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "pcap_actors.csv"
    table.to_csv(out, index=False)
    log.info("wrote %d (source address, cluster) rows for %d addresses to %s", len(table), table["src_ip"].nunique(), out)
    events = cfg.results_dir / "events" / "pcap.csv"
    log.info("wrote %d flows to %s", write_flow_events(results, events), events)
