import csv
import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from honeynet.steps.correlate import (
    EVENT_COLUMNS,
    Event,
    build_timeline,
    build_timelines,
    load_events,
    match_level,
    parse_time,
)
from honeynet.steps.pcap_actors import flow_event_rows
from honeynet.tools import suricata as suricata_tool

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "cowrie"))
_spec = importlib.util.spec_from_file_location("run_cowrie", ROOT / "cowrie" / "run_cowrie.py")
run_cowrie = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_cowrie)


def t(text):
    return parse_time(text)


def ev(source, start, end=None, ip="1.2.3.4", **kw):
    return Event(source=source, ip=ip, start=t(start), end=t(end or start), **kw)


def test_parse_time_accepts_the_formats_the_tools_write():
    expected = datetime(2026, 12, 16, 1, 2, 3, tzinfo=UTC)
    for text in ("2026-12-16T01:02:03Z", "2026-12-16T01:02:03+0000", "2026-12-16T01:02:03+00:00",
                 "2026-12-16T01:02:03"):
        assert t(text) == expected


def test_same_connection_is_tied_at_connection_level():
    a = ev("suricata", "2026-12-16T10:00:00+0000", src_port=51344)
    b = ev("cowrie", "2026-12-16T10:00:01Z", src_port=51344)
    assert match_level(a, b) == "connection"


def test_an_alert_in_the_middle_of_a_long_session_is_the_same_connection():
    session = ev("cowrie", "2026-12-16T10:00:00Z", "2026-12-16T10:30:00Z", src_port=51344)
    alert = ev("suricata", "2026-12-16T10:17:00Z", src_port=51344)
    assert match_level(session, alert) == "connection"


def test_same_port_far_apart_in_time_is_not_the_same_connection():
    # source ports are reused: an hour later the same port is a different connection
    a = ev("suricata", "2026-12-16T10:00:00Z", src_port=51344)
    b = ev("cowrie", "2026-12-16T11:00:00Z", src_port=51344)
    assert match_level(a, b) == "ip_only"


def test_overlapping_spans_are_tied_by_window_even_with_different_ports():
    a = ev("pcap", "2026-12-16T10:00:00Z", "2026-12-16T12:00:00Z")
    b = ev("cowrie", "2026-12-16T11:00:00Z", src_port=40000)
    assert match_level(a, b) == "window"


def test_tolerance_bridges_a_small_gap():
    a = ev("suricata", "2026-12-16T10:00:00Z", "2026-12-16T10:01:00Z")
    b = ev("cowrie", "2026-12-16T10:04:00Z")
    assert match_level(a, b) == "window"


def test_2018_capture_against_2026_logs_is_ip_only_not_an_error():
    a = ev("pcap", "2018-05-19T19:15:06Z", "2018-05-21T06:14:57Z")
    b = ev("suricata", "2026-12-10T16:30:46+0000")
    assert match_level(a, b) == "ip_only"


def test_never_ties_the_same_tool_or_different_ips():
    assert match_level(ev("cowrie", "2026-12-16T10:00:00Z"), ev("cowrie", "2026-12-16T10:00:00Z")) is None
    assert match_level(ev("cowrie", "2026-12-16T10:00:00Z"),
                       ev("suricata", "2026-12-16T10:00:00Z", ip="9.9.9.9")) is None


def test_outbound_rows_are_never_tied_to_attackers():
    a = ev("pcap", "2026-12-16T10:00:00Z", direction="outbound")
    b = ev("cowrie", "2026-12-16T10:00:00Z")
    assert match_level(a, b) is None


def test_timeline_is_in_time_order_and_records_the_ties():
    events = [
        ev("cowrie", "2026-12-16T19:13:00Z", src_port=51344, kind="session", ref="s1", label="login success"),
        ev("suricata", "2026-12-16T16:30:00Z", src_port=40001, kind="sid", ref="9000090", label="HTTP POST"),
        ev("suricata", "2026-12-16T19:13:01Z", src_port=51344, kind="sid", ref="1000024", label="SSH session"),
    ]
    result = build_timeline(events)
    assert [r["ref"] for r in result["timeline"]] == ["9000090", "s1", "1000024"]   # web probe before SSH
    assert result["link_level"] == "connection"
    tie = result["timeline"][1]["matched"]
    assert {"source": "suricata", "ref": "1000024", "level": "connection"} in tie
    assert result["timeline"][0]["matched"] == []      # the web probe is tied to nothing, and that is fine


def test_ip_only_is_reported_on_the_ip_but_not_attached_to_events():
    events = [ev("pcap", "2018-05-19T19:15:06Z"), ev("suricata", "2026-12-10T16:30:46+0000")]
    result = build_timeline(events)
    assert result["link_level"] == "ip_only"
    assert all(row["matched"] == [] for row in result["timeline"])


def test_the_same_connection_wins_over_time_overlap_and_lists_are_capped():
    alerts = [ev("suricata", f"2026-12-16T10:00:{i:02d}Z", src_port=1000 + i, ref=str(i)) for i in range(20)]
    session = ev("cowrie", "2026-12-16T10:00:07Z", src_port=1007, ref="s1")
    (row,) = [r for r in build_timeline(alerts + [session])["timeline"] if r["source"] == "cowrie"]
    assert row["matched"] == [{"source": "suricata", "ref": "7", "level": "connection"}]
    loose = ev("cowrie", "2026-12-16T10:00:07Z", src_port=5, ref="s2")        # no matching port: nearest by time
    (row,) = [r for r in build_timeline(alerts + [loose])["timeline"] if r["source"] == "cowrie"]
    assert len(row["matched"]) == 5 and {m["level"] for m in row["matched"]} == {"window"}
    assert row["matched"][0]["ref"] == "7"


def test_long_spans_are_found_by_the_time_index():
    cluster = ev("pcap", "2026-12-16T01:00:00Z", "2026-12-16T23:00:00Z", ref="port22_cluster01")
    session = ev("cowrie", "2026-12-16T15:00:00Z", src_port=4000, ref="s1")
    (row,) = [r for r in build_timeline([cluster, session])["timeline"] if r["source"] == "cowrie"]
    assert row["matched"] == [{"source": "pcap", "ref": "port22_cluster01", "level": "window"}]


def test_only_ips_seen_by_two_tools_get_a_timeline():
    events = [ev("cowrie", "2026-12-16T10:00:00Z", ip="1.1.1.1"),
              ev("cowrie", "2026-12-16T10:00:00Z", ip="2.2.2.2"),
              ev("suricata", "2026-12-16T10:00:00Z", ip="2.2.2.2")]
    assert list(build_timelines(events)) == ["2.2.2.2"]


def write_events(results, name, rows):
    folder = results / "events"
    folder.mkdir(parents=True, exist_ok=True)
    with open(folder / f"{name}.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=EVENT_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def test_missing_events_folder_gives_no_events(tmp_path):
    assert load_events(tmp_path) == []


def test_load_events_skips_bad_rows_and_tolerates_missing_columns(tmp_path):
    folder = tmp_path / "events"
    folder.mkdir()
    (folder / "suricata.csv").write_text(
        "source,src_ip,start,end\n"
        "suricata,1.2.3.4,2026-12-16T10:00:00+0000,2026-12-16T10:05:00+0000\n"
        "suricata,,2026-12-16T10:00:00Z,\n"            # no IP
        "suricata,1.2.3.4,not a time,\n")               # bad time
    events = load_events(tmp_path)
    assert len(events) == 1 and events[0].end > events[0].start and events[0].src_port is None


def test_pcap_label_is_filled_from_the_verdicts_by_entity_id(tmp_path):
    write_events(tmp_path, "pcap", [{"source": "pcap", "src_ip": "1.2.3.4", "start": "2026-12-16T10:00:00Z",
                                     "end": "2026-12-16T11:00:00Z", "kind": "flow", "label": "SSH flow", "ref": "port22_cluster03"}])
    (tmp_path / "verdicts").mkdir()
    (tmp_path / "verdicts" / "pcap.json").write_text(
        json.dumps([{"entity_id": "port22_cluster03", "label": "SSH brute force"}]))
    assert load_events(tmp_path)[0].label == "SSH brute force"


def test_all_writers_use_the_correlator_columns():
    assert suricata_tool.EVENT_COLUMNS == EVENT_COLUMNS
    assert run_cowrie.EVENT_COLUMNS == EVENT_COLUMNS


def test_pcap_flows_become_events_with_their_connection():
    df = pd.DataFrame([{"src_ip": "1.2.3.4", "src_port": 51344, "dst_ip": "192.168.0.120", "dst_port": 2222,
                        "bidirectional_first_seen_ms": 1797400000000, "bidirectional_last_seen_ms": 1797400005000,
                        "bidirectional_packets": 14, "dst2src_packets": 6, "cluster": 3}])
    (row,) = flow_event_rows(df, 22)
    assert list(row) == EVENT_COLUMNS
    assert (row["kind"], row["src_port"], row["dest_port"], row["ref"]) == ("flow", 51344, 2222, "port22_cluster03")
    assert (row["direction"], row["answered"], row["label"]) == ("inbound", "yes", "SSH flow")
    telnet = df.drop(columns=["cluster"]).assign(dst2src_packets=0)        # Telnet is not clustered
    (row,) = flow_event_rows(telnet, 23)
    assert (row["ref"], row["answered"], row["label"]) == ("port23_flows", "no", "Telnet flow")


def test_pcap_flows_tied_to_nothing_are_counted_not_listed():
    session = ev("cowrie", "2026-12-16T10:00:00Z", src_port=51344, kind="session", ref="s1")
    tied = ev("pcap", "2026-12-16T10:00:00Z", src_port=51344, kind="flow", ref="port22_cluster03")
    lonely = [ev("pcap", f"2026-12-16T12:00:{i:02d}Z", src_port=40000 + i, kind="flow") for i in range(3)]
    result = build_timeline([session, tied, *lonely])
    assert [r["source"] for r in result["timeline"]] == ["cowrie", "pcap"]
    assert result["untied"] == {"pcap": 3}


def test_suricata_keeps_one_row_per_rule_per_connection(tmp_path):
    agg = suricata_tool.Aggregator()
    for ts, sid in [("2026-12-16T10:00:00.1+0000", 1000022), ("2026-12-16T10:00:00.2+0000", 1000024),
                    ("2026-12-16T10:00:09.0+0000", 1000024), ("2026-12-16T10:00:05.0+0000", 1000024)]:
        agg.add({"timestamp": ts, "flow_id": 77, "src_ip": "1.2.3.4", "src_port": 51344, "dest_port": 2222,
                 "alert": {"signature_id": sid, "signature": f"rule {sid}"}})
    path = tmp_path / "events" / "suricata.csv"
    assert suricata_tool.write_events(agg, str(path)) == 2
    rows = list(csv.DictReader(open(path)))
    established = next(r for r in rows if r["ref"] == "1000024")
    assert (established["count"], established["src_port"]) == ("3", "51344")
    assert (established["start"], established["end"]) == ("2026-12-16T10:00:00.2+0000", "2026-12-16T10:00:09.0+0000")


def test_cowrie_keeps_one_row_per_session(tmp_path):
    sessions = {}
    log = [("cowrie.session.connect", "2026-12-16T10:00:00Z", {"src_port": 51344, "dst_port": 2223, "protocol": "telnet"}),
           ("cowrie.login.failed", "2026-12-16T10:00:01Z", {}),
           ("cowrie.login.success", "2026-12-16T10:00:02Z", {}),
           ("cowrie.command.input", "2026-12-16T10:00:03Z", {}),
           ("cowrie.command.input", "2026-12-16T10:00:04Z", {}),
           ("cowrie.session.closed", "2026-12-16T10:00:09Z", {})]
    for eid, ts, extra in log:
        run_cowrie.session_event(sessions, {"session": "s1", **extra}, eid, "1.2.3.4", ts)
    run_cowrie.session_event(sessions, {"session": "s0"}, "cowrie.session.closed", "1.2.3.4", "x")   # no connect seen
    path = tmp_path / "events" / "cowrie.csv"
    assert run_cowrie.write_events(sessions, path) == 1
    (row,) = csv.DictReader(open(path))
    assert row["label"] == "telnet: login success, 2 command(s)"
    assert (row["start"], row["end"], row["src_port"], row["ref"]) == ("2026-12-16T10:00:00Z", "2026-12-16T10:00:09Z",
                                                                       "51344", "s1")


def test_events_are_found_in_any_events_folder_under_results(tmp_path):
    write_events(tmp_path / "cowrie", "cowrie", [{"source": "cowrie", "src_ip": "1.2.3.4",
                                                  "start": "2026-12-16T10:00:00Z"}])
    write_events(tmp_path, "suricata", [{"source": "suricata", "src_ip": "1.2.3.4",
                                         "start": "2026-12-16T10:00:00+0000"}])
    assert sorted(e.source for e in load_events(tmp_path)) == ["cowrie", "suricata"]
