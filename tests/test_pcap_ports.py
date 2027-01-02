import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("pcap_analysis", Path(__file__).parent.parent / "pcap" / "pcap_analysis.py")
pa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pa)


def test_ssh_and_telnet_also_capture_the_honeypot_ports():
    assert pa.bpf_for(22) == "tcp port 22 or tcp port 2222"
    assert pa.bpf_for(23) == "tcp port 23 or tcp port 2223"


def test_other_ports_are_unchanged():
    assert pa.bpf_for(80) == "tcp port 80"
    assert pa.bpf_for(10110) == "tcp port 10110"
