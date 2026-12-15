from iot_scanner import sniffer_tocho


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
