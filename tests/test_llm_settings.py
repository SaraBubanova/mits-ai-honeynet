import json

from honeynet import llm
from honeynet.steps import suricata_verdict as sv

KEYS = ["LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL", "LLM_TIMEOUT"]


def clear(monkeypatch):
    for k in KEYS:
        monkeypatch.delenv(k, raising=False)
        monkeypatch.delenv(f"{k}_SURICATA_VERDICT", raising=False)
        monkeypatch.delenv(f"{k}_PCAP_VERDICT", raising=False)


def test_a_step_setting_overrides_the_shared_one_for_that_step_only(monkeypatch):
    clear(monkeypatch)
    monkeypatch.setenv("LLM_BASE_URL", "https://hosted.example/v1")
    monkeypatch.setenv("LLM_BASE_URL_SURICATA_VERDICT", "http://localhost:11434/v1")
    monkeypatch.setenv("LLM_API_KEY", "k")
    monkeypatch.setenv("LLM_MODEL", "big")
    monkeypatch.setenv("LLM_MODEL_SURICATA_VERDICT", "qwen3:8b")
    assert llm.setting("suricata_verdict", "LLM_BASE_URL") == "http://localhost:11434/v1"
    assert llm.setting("pcap_verdict", "LLM_BASE_URL") == "https://hosted.example/v1"
    assert (llm.model_for("suricata_verdict"), llm.model_for("pcap_verdict")) == ("qwen3:8b", "big")
    assert llm.configured("suricata_verdict") and llm.configured("pcap_verdict")


def test_a_step_can_be_configured_on_its_own(monkeypatch):
    clear(monkeypatch)
    for k, v in (("LLM_BASE_URL", "http://localhost:11434/v1"), ("LLM_API_KEY", "ollama"), ("LLM_MODEL", "qwen3:8b")):
        monkeypatch.setenv(f"{k}_SURICATA_VERDICT", v)
    assert llm.configured("suricata_verdict") and not llm.configured("pcap_verdict")


def test_chat_sends_the_steps_own_url_key_and_model(monkeypatch):
    clear(monkeypatch)
    monkeypatch.setenv("LLM_BASE_URL_SURICATA_VERDICT", "http://localhost:11434/v1")
    monkeypatch.setenv("LLM_API_KEY_SURICATA_VERDICT", "ollama")
    monkeypatch.setenv("LLM_MODEL_SURICATA_VERDICT", "qwen3:8b")
    sent = {}

    class Reply:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()

    def fake_urlopen(req, timeout, context):
        sent.update(url=req.full_url, auth=req.headers["Authorization"], model=json.loads(req.data)["model"])
        return Reply()

    monkeypatch.setattr(llm.urllib.request, "urlopen", fake_urlopen)
    assert llm.chat("suricata_verdict", "s", "u") == "ok"
    assert sent == {"url": "http://localhost:11434/v1/chat/completions", "auth": "Bearer ollama", "model": "qwen3:8b"}


def test_suricata_reply_parsing():
    assert sv.parse_reply('<think>hmm</think>\n```json\n{"severity": "high"}\n```') == {"severity": "high"}
    assert sv.parse_reply("not json")["parse_error"] is True


def test_suricata_without_a_model_still_answers(monkeypatch):
    clear(monkeypatch)
    assert sv.ask({"total_alerts": 1}) == {"error": "no LLM configured"}


def test_summary_uses_the_shared_helper(monkeypatch):
    from honeynet.steps import summary
    clear(monkeypatch)
    assert summary.ask_model({"overall": {}}) is None                       # no model: no text, no crash
    monkeypatch.setenv("LLM_BASE_URL_SUMMARY", "http://localhost:11434/v1")
    monkeypatch.setenv("LLM_API_KEY_SUMMARY", "ollama")
    monkeypatch.setenv("LLM_MODEL_SUMMARY", "qwen3:8b")
    seen = {}
    monkeypatch.setattr(summary.llm, "chat",
                        lambda step, system, user: seen.setdefault("step", step) and '```json\n{"executive_summary": "x"}\n```')
    assert summary.ask_model({"overall": {}}) == {"executive_summary": "x"}
    assert seen["step"] == "summary"


def test_summary_rejects_a_reply_that_is_not_an_object(monkeypatch):
    import pytest

    from honeynet.steps import summary
    for k, v in (("LLM_BASE_URL", "u"), ("LLM_API_KEY", "k"), ("LLM_MODEL", "m")):
        monkeypatch.setenv(f"{k}_SUMMARY", v)
    monkeypatch.setattr(summary.llm, "chat", lambda *a: "[1, 2]")
    with pytest.raises(TypeError):
        summary.ask_model({})


def test_cowrie_shows_only_its_own_four_stage_counter(caplog, monkeypatch):
    import logging

    from honeynet import cli
    monkeypatch.setattr(cli, "run_step", lambda name, cfg: "ran")   # no real work: only the banners matter here
    with caplog.at_level(logging.INFO, logger="honeynet"):
        cli.run_steps(["cowrie_verdict"], None)
        cli.run_steps(["pcap_split", "pcap_flows"], None)
    banners = [r.getMessage() for r in caplog.records if r.getMessage().startswith("=== [")]
    assert banners == ["=== [1/2] pcap_split ===", "=== [2/2] pcap_flows ==="]
