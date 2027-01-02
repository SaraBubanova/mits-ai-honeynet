import json

import pytest

from honeynet.steps import pcap_verdict as pv


def cluster(port=22, reply_pkts=3.0, ssh=None, http=None, direction="inbound"):
    s = {"entity_id": f"port{port}_cluster01", "kind": "cluster", "port": port, "flows": 200,
         "share_of_port_flows": 0.25, "first_seen": "2026-12-16T10:00:00Z", "last_seen": "2026-12-16T11:00:00Z",
         "distinct_source_ips": 4, "distinct_destination_ips": 1, "direction_hint": direction,
         "profile": {"pkts": 12.0, "reply_pkts": reply_pkts}, "distinguishing": {}}
    if ssh is not None:
        s["ssh"] = ssh
    if http is not None:
        s["http"] = http
    return s


@pytest.fixture(autouse=True)
def full_format(monkeypatch):
    monkeypatch.setattr(pv, "LEAN", False)      # a VERDICT_STYLE in .env must not change what these tests check


def test_a_successful_login_is_confirmed_and_named():
    s = cluster(ssh={"auth_success": {"success": 3, "failed": 40, "unknown": 7}, "flows_without_ssh_record": 2,
                     "clients": {"SSH-2.0-libssh-0.5.2": 40}})
    c = pv.code_fields(s)
    assert c["compromise_status"] == "confirmed"
    assert c["behaviours"] == ["login_success"]
    assert {"type": "ssh_banner", "value": "SSH-2.0-libssh-0.5.2"} in c["indicators"]
    assert "SSH login outcomes: success 3, failed 40, unknown 7; 2 flow(s) without an SSH record" in \
        [e["claim"] for e in c["evidence"]]
    assert pv.SSH_GAP in c["data_gaps"]
    assert "7 SSH flow(s) have no recorded login outcome, so more logins may have succeeded" in c["data_gaps"]


def test_failed_logins_only_are_attempted():
    s = cluster(ssh={"auth_success": {"failed": 5}, "flows_without_ssh_record": 0})
    assert pv.code_fields(s)["compromise_status"] == "attempted"


def test_a_scan_without_logins_is_unknown_not_attempted_or_none():
    c = pv.code_fields(cluster(reply_pkts=0.0, ssh={"auth_success": {}, "flows_without_ssh_record": 200}))
    assert c["compromise_status"] == "unknown"
    assert c["behaviours"] == ["port_scan"]


def test_http_cluster_gets_the_user_agent_and_no_ssh_gap():
    c = pv.code_fields(cluster(port=80, http={"user_agent_x": {"zgrab/0.x": 50}}, direction="mixed"))
    assert c["indicators"] == [{"type": "port", "value": "80"}, {"type": "user_agent", "value": "zgrab/0.x"}]
    assert pv.SSH_GAP not in c["data_gaps"]
    assert c["direction"] == "both"


def test_code_wins_for_single_values_and_keeps_the_models_additions():
    s = cluster(ssh={"auth_success": {"success": 1}, "flows_without_ssh_record": 0})
    model = {"entity_id": s["entity_id"], "compromise_status": "none", "direction": "outbound",
             "behaviours": ["ssh_bruteforce", "login_success"],
             "evidence": [{"claim": "Short, uniform sessions suggest a script", "tool": "nfstream"}],
             "data_gaps": ["The rare flows in this cluster may be a second tool"]}
    v = pv.merge_code_fields(model, s)
    assert (v["compromise_status"], v["direction"]) == ("confirmed", "inbound")
    assert v["behaviours"] == ["login_success", "ssh_bruteforce"]               # no duplicate, code first
    assert v["evidence"][-1]["claim"] == "Short, uniform sessions suggest a script"
    assert v["data_gaps"][-1] == "The rare flows in this cluster may be a second tool"
    assert v["data_gaps"][:len(pv.GENERAL_GAPS)] == pv.GENERAL_GAPS


def test_lean_verdicts_get_plain_evidence_and_no_data_gaps(monkeypatch):
    monkeypatch.setattr(pv, "LEAN", True)
    v = pv.merge_code_fields({"evidence": ["looks automated"], "data_gaps": ["x"]}, cluster())
    assert all(isinstance(e, str) for e in v["evidence"]) and v["evidence"][-1] == "looks automated"
    assert "data_gaps" not in v


def test_a_model_reply_is_merged_and_a_missing_one_stays_unreviewed(monkeypatch):
    a = cluster(ssh={"auth_success": {"failed": 2}, "flows_without_ssh_record": 0})
    b = {**cluster(), "entity_id": "port22_cluster02"}
    reply = [{"entity_id": a["entity_id"], "label": "SSH brute force", "severity": "medium", "confidence": 0.7,
              "summary": "Password guessing.", "compromise_status": "confirmed",
              "evidence": [{"claim": "uniform timing", "tool": "nfstream"}]}]
    monkeypatch.setattr(pv.llm, "chat", lambda step, system, user: json.dumps(reply))
    monkeypatch.setattr(pv.llm, "model_for", lambda step: "test-model")
    got = {v["entity_id"]: v for v in pv._ask_group("pcap_verdict", [(a, {}), (b, {})], {"22": {}}, [], True)}
    assert got[a["entity_id"]]["compromise_status"] == "attempted"           # the model said confirmed: code wins
    assert got[a["entity_id"]]["evidence"][-1]["claim"] == "uniform timing"
    assert got["port22_cluster02"]["label"] == "unreviewed"
    assert got["port22_cluster02"]["indicators"] == [{"type": "port", "value": "22"}]


def test_the_prompt_tells_the_model_what_the_code_fills_in():
    assert "Filled in by the code" in pv.SYSTEM_BASE
    assert "Use compromise_status 'confirmed' only if" not in pv.SYSTEM_BASE
