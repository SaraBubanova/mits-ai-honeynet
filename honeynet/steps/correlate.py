"""Link Suricata, Cowrie and PCAP events into one time-ordered timeline per source IP.

Not a pipeline step: summary.py calls build_timelines() once all sources have run.
Input:  events/<tool>.csv anywhere under <results> (Cowrie writes into its own output folder), one file
        per tool, columns in EVENT_COLUMNS (a missing file is fine; so is a missing optional column):
          pcap      one row per flow          (pcap_actors.py)
          suricata  one row per rule per flow (honeynet/tools/suricata.py)
          cowrie    one row per session       (cowrie/run_cowrie.py)
Output: {ip: timeline} for every IP seen by two or more tools. Nothing is written here.
Plain code, no model: the timeline is what the report shows, the model never sees it.

Why: the per-tool verdicts keep one first/last time per IP, so they cannot say whether the
web probe came before or after the SSH attempts. These event rows carry a time each.

How two events from different tools are tied, strongest first:
  connection  same IP and the same attacker source port, with the time spans touching (CONNECTION_GAP slack).
              An alert in the middle of a long session still belongs to that session.
              The attacker's source port survives port forwarding (2222 <-> 22), so it is a
              better key than the destination port.
  window      same IP and the time spans overlap, each widened by TOLERANCE.
  ip_only     same IP and nothing else: a weak fact, kept at IP level and never attached to events.
Rows marked outbound (our own host contacting the outside) are shown but never tied to attackers.
A busy IP has thousands of PCAP flows: flows tied to nothing are left out of the timeline and only counted
("untied"), as connection attempts no other tool saw.

A tie says two tools saw the same thing. It is not more evidence that the thing is malicious: it must not
raise a verdict's severity or confidence.
"""
import csv
import json
import logging
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

log = logging.getLogger("honeynet")

TOLERANCE = timedelta(minutes=5)         # slack when comparing time spans
CONNECTION_GAP = timedelta(seconds=2)    # same source port and spans this close = same connection
MAX_TIES = 5                             # most events of another tool listed against one event
STRENGTH = {"ip_only": 1, "window": 2, "connection": 3}

EVENT_COLUMNS = ["source", "src_ip", "start", "end", "kind", "label",
                 "src_port", "dest_port", "count", "ref", "direction", "answered"]
REQUIRED = ("source", "src_ip", "start")


@dataclass(frozen=True)
class Event:
    source: str                  # "pcap" | "suricata" | "cowrie"
    ip: str
    start: datetime              # UTC
    end: datetime
    kind: str = ""               # "flow" | "alert" | "session"
    label: str = ""
    src_port: int | None = None
    dest_port: int | None = None
    count: int = 1
    ref: str = ""                # entity_id, rule id or session id: how to find it in the tool's own output
    direction: str = ""          # "inbound" | "outbound" | ... (may be empty)
    answered: str = ""           # PCAP: "yes" if the honeypot sent anything back, "no" if not, "" unknown


def parse_time(text):
    """Handles ...Z, ...+0000 and ...+00:00. No time zone is read as UTC."""
    text = re.sub(r"Z$", "+00:00", text.strip())
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    t = datetime.fromisoformat(text)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _int_or_none(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def match_level(a, b):
    """How two events are tied: 'connection', 'window', 'ip_only', or None (not comparable)."""
    if a.source == b.source or a.ip != b.ip:
        return None
    if "outbound" in (a.direction, b.direction):
        return None
    if (a.src_port is not None and a.src_port == b.src_port
            and a.start - CONNECTION_GAP <= b.end and b.start - CONNECTION_GAP <= a.end):
        return "connection"
    if a.start - TOLERANCE <= b.end and b.start - TOLERANCE <= a.end:
        return "window"
    return "ip_only"


class _Index:
    """One tool's events for one IP, searchable by source port and by time."""

    def __init__(self, events):
        self.by_start = sorted(events, key=lambda e: e.start)
        self.starts = [e.start for e in self.by_start]
        self.longest = max((e.end - e.start for e in events), default=timedelta(0))
        self.by_port = {}
        for e in events:
            if e.src_port is not None:
                self.by_port.setdefault(e.src_port, []).append(e)

    def ties(self, e):
        """(level, events) of the strongest tie to e: the same connection, else the nearest overlapping ones."""
        same = [o for o in self.by_port.get(e.src_port, ()) if match_level(e, o) == "connection"]
        if same:
            return "connection", same[:MAX_TIES]
        low = bisect_left(self.starts, e.start - TOLERANCE - self.longest)
        high = bisect_right(self.starts, e.end + TOLERANCE)
        near = [o for o in self.by_start[low:high] if match_level(e, o) == "window"]
        near.sort(key=lambda o: abs(o.start - e.start))
        return ("window", near[:MAX_TIES]) if near else (None, [])


def build_timeline(events):
    """The timeline of one IP: its events in time order, each with the events of other tools it is tied to.

    An event lists the same connection if there is one, otherwise the nearest events whose time overlaps
    (at most MAX_TIES either way, so a busy IP does not produce thousand-entry lists).
    """
    ordered = sorted(events, key=lambda e: (e.start, e.source, e.ref))
    indexes = {}
    for source in {e.source for e in ordered}:
        indexes[source] = _Index([e for e in ordered if e.source == source])

    strongest = None
    rows = []
    untied = {}
    for e in ordered:
        matched = []
        for source, index in indexes.items():
            if source == e.source or e.direction == "outbound":
                continue
            level, found = index.ties(e)
            if level and (strongest is None or STRENGTH[level] > STRENGTH[strongest]):
                strongest = level
            matched += [{"source": o.source, "ref": o.ref, "level": level} for o in found]
        if e.kind == "flow" and not matched:
            untied[e.source] = untied.get(e.source, 0) + 1
            continue
        rows.append({
            "time": e.start.isoformat(), "end": e.end.isoformat(), "source": e.source,
            "kind": e.kind, "label": e.label, "src_port": e.src_port, "dest_port": e.dest_port,
            "count": e.count, "ref": e.ref, "direction": e.direction, "answered": e.answered,
            "matched": matched,
        })
    if strongest is None:   # same IP in two tools, but nothing ties the events: a weak fact, kept on the IP
        attackers = {e.source for e in ordered if e.direction != "outbound"}
        strongest = "ip_only" if len(attackers) > 1 else None
    return {"ip": ordered[0].ip if ordered else None, "sources": sorted(indexes),
            "link_level": strongest, "timeline": rows, "untied": untied}


def build_timelines(events):
    """{ip: timeline} for every IP seen by at least two tools."""
    per_ip = {}
    for e in events:
        per_ip.setdefault(e.ip, []).append(e)
    return {ip: build_timeline(group) for ip, group in per_ip.items()
            if len({e.source for e in group}) >= 2}


def load_events(results_dir):
    """Read every events/*.csv under <results>. Unreadable rows are skipped and counted, never fatal."""
    results = Path(results_dir)
    events, skipped = [], 0
    for path in sorted(p for p in results.rglob("*.csv") if p.parent.name == "events"):
        with open(path, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                try:
                    if not all(row.get(k) for k in REQUIRED):
                        raise ValueError("missing field")
                    start = parse_time(row["start"])
                    end = parse_time(row["end"]) if row.get("end") else start
                    events.append(Event(
                        source=row["source"], ip=row["src_ip"], start=start, end=max(start, end),
                        kind=row.get("kind") or "", label=row.get("label") or "",
                        src_port=_int_or_none(row.get("src_port")), dest_port=_int_or_none(row.get("dest_port")),
                        count=_int_or_none(row.get("count")) or 1, ref=row.get("ref") or "",
                        direction=row.get("direction") or "", answered=row.get("answered") or ""))
                except (ValueError, TypeError):
                    skipped += 1
    if skipped:
        log.warning("correlate: skipped %d unreadable event row(s)", skipped)
    return fill_pcap_labels(events, results)


def fill_pcap_labels(events, results):
    """PCAP events are written before the verdicts exist: the cluster's label comes from pcap.json by ref (entity_id)."""
    for name in ("pcap.json", "pcap_lean.json"):
        path = results / "verdicts" / name
        if path.is_file():
            labels = {v["entity_id"]: v.get("label", "") for v in json.loads(path.read_text())}
            break
    else:
        return events
    return [Event(**{**e.__dict__, "label": labels[e.ref]})
            if e.source == "pcap" and labels.get(e.ref) else e for e in events]
