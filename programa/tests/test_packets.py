"""Paquetes por protocolo de descubrimiento: diagnóstico de una red que no deja pasar anuncios."""

from scapy.all import ARP, Ether, IP, UDP, Raw, wrpcap

import net_device_scanner as cli
from iot_scanner import report, sniffer
from tests import lab_packets as lab


def _udp(mac, port):
    return Ether(src=mac, dst="01:00:5e:00:00:fb") / IP(src="10.0.0.9", dst="224.0.0.251") / \
        UDP(sport=port, dport=port) / Raw(b"x")


def test_counts_discovery_protocols_with_zeros():
    s = sniffer.PassiveSniffer(ignore_macs=["aa:aa:aa:aa:aa:aa"])
    s.handle_packet(Ether(src="02:00:00:00:00:01") / ARP(psrc="10.0.0.1"))
    s.handle_packet(_udp("02:00:00:00:00:01", 1900))
    s.handle_packet(_udp("02:00:00:00:00:02", 5355))
    s.handle_packet(_udp("aa:aa:aa:aa:aa:aa", 5353))          # el propio equipo no cuenta
    stats = s.packet_stats()
    assert stats["total"] == 4
    assert stats["by_protocol"]["ARP"] == 1 and stats["by_protocol"]["SSDP"] == 1
    assert stats["by_protocol"]["LLMNR"] == 1
    assert stats["by_protocol"]["mDNS"] == 0                    # los ceros también aparecen
    assert list(stats["by_protocol"]) == list(sniffer.DISCOVERY_PROTOCOLS)


def test_hint_when_no_mdns():
    packets = {"total": 500, "by_protocol": {"mDNS": 0, "SSDP": 12}}
    hints = report.packet_hints(packets)
    assert len(hints) == 1 and "mDNS" in hints[0] and "Apple" in hints[0]
    assert report.packet_hints({"total": 500, "by_protocol": {"mDNS": 3, "SSDP": 1}}) == []
    assert report.packet_hints({"total": 0, "by_protocol": {}}) == []          # sin escucha, sin aviso
    assert report.packet_hints(None) == []


def test_cli_pcap_reports_packets(tmp_path, capsys):
    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), lab.lab_packets())
    out = tmp_path / "informe.json"
    assert cli.main(["--pcap", str(pcap), "-o", str(out)]) == 0
    import json
    summary = json.loads(out.read_text(encoding="utf-8"))["summary"]
    assert summary["packets"]["total"] == len(lab.lab_packets())
    assert summary["packets"]["by_protocol"]["mDNS"] > 0
    assert "Paquetes recibidos:" in capsys.readouterr().out


def test_gui_summary_shows_packets_and_hint():
    import gui
    s = {"device_count": 1, "identified_count": 0, "top_protocols": [], "device_types": [], "alerts": [],
         "packets": {"total": 300, "by_protocol": {"ARP": 40, "mDNS": 0, "SSDP": 5}}}
    text = gui.ScannerApp._summary_text(s)
    assert "Paquetes recibidos: 300" in text and "mDNS" in text and "[!]" in text
