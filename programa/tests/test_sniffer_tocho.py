import pytest
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap

from iot_scanner import sniffer_tocho


def test_describe_beacon_shows_network():
    pkt = RadioTap() / Dot11(addr2="aa:bb:cc:dd:ee:ff") / Dot11Beacon() / Dot11Elt(ID=0, info=b"MiRed")
    out = sniffer_tocho.describe(pkt)
    assert "aa:bb:cc:dd:ee:ff" in out and "MiRed" in out


def test_monitor_without_iface_fails():
    with pytest.raises(SystemExit):
        sniffer_tocho.main(["-m"])


def test_pcap_reads_offline(monkeypatch):
    seen = {}
    monkeypatch.setattr(sniffer_tocho, "sniff", lambda **kw: seen.update(kw))
    sniffer_tocho.sniff_all(pcap="captura.pcap")
    assert seen["offline"] == "captura.pcap" and "iface" not in seen


def test_live_defaults_to_all_interfaces(monkeypatch):
    seen = {}
    monkeypatch.setattr(sniffer_tocho, "sniff", lambda **kw: seen.update(kw))
    monkeypatch.setattr(sniffer_tocho, "get_if_list", lambda: ["if0", "if1"])
    sniffer_tocho.sniff_all()
    assert seen["iface"] == ["if0", "if1"]


def test_live_uses_given_interface(monkeypatch):
    seen = {}
    monkeypatch.setattr(sniffer_tocho, "sniff", lambda **kw: seen.update(kw))
    sniffer_tocho.sniff_all(iface="eth0")
    assert seen["iface"] == "eth0" and "offline" not in seen
