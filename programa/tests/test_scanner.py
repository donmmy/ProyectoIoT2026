import csv
import json
import threading
import time

import pytest

from iot_scanner import discovery, heuristics, report
from iot_scanner.device import Device
from iot_scanner.sniffer import PassiveSniffer, sanitize_text, tls_sni
from tests import lab_packets as lab


@pytest.fixture
def devices():
    s = PassiveSniffer()
    for pkt in lab.lab_packets():
        s.handle_packet(pkt)
    heuristics.classify_all(s.devices)
    return s.devices


# ---------------- Hito 1 ----------------

def test_validate_network():
    assert discovery.validate_network("192.168.1.77/24") == "192.168.1.0/24"
    with pytest.raises(ValueError):
        discovery.validate_network("no-es-una-red")
    with pytest.raises(ValueError):
        discovery.validate_network("fe80::/64")


def test_vendor_random_mac():
    assert discovery.vendor_from_mac("da:a1:19:00:00:01") == "MAC aleatoria/privada"


def test_vendor_unknown_never_returns_mac():
    v = discovery.vendor_from_mac("00:00:00:00:00:00")
    assert ":" not in v or v != "00:00:00:00:00:00"


# ---------------- Hito 2 ----------------

def test_multicast_source_ignored_and_devices_aggregated(devices):
    assert set(devices) == {lab.CAM, lab.CAST, lab.PLUG, lab.SENSOR, lab.EVIL, lab.MATTER}


def test_arp_gives_ip_in_passive_mode(devices):
    assert devices[lab.CAM].ip == "192.168.1.10"
    assert "ARP" in devices[lab.CAM].protocols


def test_served_vs_client_ports(devices):
    assert devices[lab.CAM].ports_src == {554, 23, 3702}  # 3702: WS-Discovery Hello
    assert 1883 in devices[lab.SENSOR].ports_dst
    assert not devices[lab.SENSOR].ports_src


def test_dhcp_hostname(devices):
    assert devices[lab.PLUG].hostname == "wlan0-tuya-plug"
    assert devices[lab.PLUG].ip == "192.168.1.30"  # 0.0.0.0 de DHCP no cuenta


def test_mdns_hostname_and_service(devices):
    cast = devices[lab.CAST]
    assert cast.hostname == "Chromecast-Salon"
    assert "_googlecast._tcp" in cast.mdns_services
    assert "mDNS" in cast.protocols


def test_dns_queries_and_ssdp(devices):
    assert "dev.hik-connect.com" in devices[lab.CAM].dns_queries
    evil = devices[lab.EVIL]
    assert "SSDP" in evil.protocols
    assert any(b.startswith("SSDP:") for b in evil.banners)


def test_sanitize_strips_injection(devices):
    host = devices[lab.EVIL].hostname
    for bad in ("|", "'", "!", "\x1b", ";", "<", ">"):
        assert bad not in host
    assert all("<" not in b for b in devices[lab.EVIL].banners)
    assert sanitize_text("x" * 500) == "x" * 64
    assert sanitize_text(b"\x00\x01") is None


# ---------------- Ampliación: NTP, TLS (SNI), Matter/Thread ----------------

def _sniff(*pkts):
    s = PassiveSniffer()
    for pkt in pkts:
        s.handle_packet(pkt)
    return s.devices


def test_ntp_client_is_not_a_server(devices):
    cam = devices[lab.CAM]
    assert "NTP" in cam.protocols
    assert lab.NTP_SERVER in cam.ntp_servers
    assert 123 not in cam.ports_src  # ntpd usa 123 también como cliente


def test_ntp_server_mode_marks_served_port():
    from scapy.all import IP, UDP, Ether, NTPHeader
    mac = "00:11:22:00:00:99"
    devs = _sniff(Ether(src=mac) / IP(src="192.168.1.1", dst="192.168.1.10") /
                  UDP(sport=123, dport=40000) / NTPHeader(mode=4))
    assert 123 in devs[mac].ports_src
    assert not devs[mac].ntp_servers


def test_tls_sni_extracted_and_used_as_evidence(devices):
    cam = devices[lab.CAM]
    assert "api.hik-connect.com" in cam.tls_sni
    assert "TLS" in cam.protocols
    assert 443 in cam.ports_dst


def test_tls_sni_parser_edge_cases():
    hello = lab.client_hello("a.example.com")
    assert tls_sni(hello) == "a.example.com"
    assert tls_sni(hello[:60]) is None         # ClientHello cortado en otro segmento
    assert tls_sni(b"GET / HTTP/1.1\r\n") is None
    assert tls_sni(b"") is None
    assert tls_sni(b"\x16\x03\x01\x00\x05\x01") is None


def test_tls_sni_is_sanitized(devices):
    sni = devices[lab.EVIL].tls_sni
    assert sni and all(c not in s for s in sni for c in "<>;\x1b[")


def test_sni_counts_as_domain_evidence():
    d = Device(mac="aa", tls_sni={"a3.tuyaeu.com"})
    assert heuristics.classify(d)[0]["evidence"] == ["TLS a a3.tuyaeu.com (+3)"]


def test_matter_over_ipv6(devices):
    bulb = devices[lab.MATTER]
    assert "IPv6" in bulb.protocols
    assert "fe80::daa0:11ff:fe00:6" in bulb.ipv6
    assert bulb.ip is None
    assert "_matter._tcp" in bulb.mdns_services
    assert 5540 in bulb.ports_src
    assert bulb.hostname == "D8A011000006"
    assert _labels(bulb)[0] == "Dispositivo Matter"


def test_wsd_onvif_hello(devices):
    cam = devices[lab.CAM]
    assert "WS-Discovery" in cam.protocols
    assert cam.wsd_types == {"NetworkVideoTransmitter", "Device"}
    assert "ONVIF:hardware=DS-2CD2043G2-I" in cam.banners
    assert "ONVIF:name=HIKVISION Entrada" in cam.banners  # %20 decodificado
    assert "WS-Discovery NetworkVideoTransmitter (+3)" in cam.labels[0]["evidence"]


def test_wsd_alone_identifies_camera():
    best = heuristics.classify(Device(mac="aa", wsd_types={"NetworkVideoTransmitter"}))[0]
    assert (best["label"], best["confidence"]) == ("Cámara IP / NVR", "media")


def test_wsd_probe_is_client_not_service():
    from scapy.all import IP, UDP, Ether, Raw
    mac = "00:11:22:00:00:77"
    probe = lab.wsd_message("Probe", types="dn:NetworkVideoTransmitter")
    devs = _sniff(Ether(src=mac) / IP(src="192.168.1.50", dst="239.255.255.250") /
                  UDP(sport=3702, dport=3702) / Raw(probe))
    assert "WS-Discovery" in devs[mac].protocols
    assert not devs[mac].wsd_types       # busca cámaras, no es una
    assert 3702 not in devs[mac].ports_src


def test_wsd_hostile_payloads():
    from scapy.all import IP, UDP, Ether, Raw
    mac = "00:11:22:00:00:78"
    evil = lab.wsd_message("Hello", types="dn:Net<x>work;rm",
                           scopes="onvif://www.onvif.org/name/%3Cscript%3E%1b[31m")
    junk = b"<" * 20000 + b"Action>" + b"x" * 20000   # sin cierre: no debe colgarse
    devs = _sniff(*(Ether(src=mac) / IP(src="192.168.1.51", dst="239.255.255.250") /
                    UDP(sport=3702, dport=3702) / Raw(p) for p in (evil, junk, bytes([0xff, 0xfe]))))
    dev = devs[mac]
    assert all(c not in t for t in dev.wsd_types | dev.banners for c in "<>;" + chr(27))
    assert any(b.startswith("ONVIF:name=") for b in dev.banners)


def test_wsd_alert(devices):
    keys = {(a["mac"], a["port"]) for a in report.build_alerts(devices)}
    assert (lab.CAM, 3702) in keys


class _FakeAsyncSniffer:
    """Imita a scapy.AsyncSniffer (sin timeout, como el real): entrega el tráfico del
    laboratorio y sigue capturando hasta que se llama a stop()."""
    fail_with = None

    def __init__(self, prn, **kwargs):
        assert "timeout" not in kwargs   # el AsyncSniffer real de Scapy 2.8 lo rechaza
        self.prn = prn
        self.running, self.exception = False, None
        self._halt = threading.Event()

    def start(self):
        self.running = True

        def run():
            try:
                if self.fail_with:
                    raise self.fail_with
                self.continue_sniff = True
                for pkt in lab.lab_packets():
                    self.prn(pkt)
                self._halt.wait()
            except Exception as e:
                self.exception = e
            finally:
                self.running = False
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()

    def stop(self, join=True):
        self._halt.set()


def test_live_capture_stops_early_and_keeps_packets(monkeypatch, caplog):
    from iot_scanner import sniffer
    caplog.set_level("INFO", logger="iot_scanner")
    monkeypatch.setattr(sniffer, "AsyncSniffer", _FakeAsyncSniffer)
    stop = threading.Event()
    threading.Timer(0.3, stop.set).start()
    t0 = time.monotonic()
    devs = sniffer.sniff_live("lab0", 30, stop_event=stop)
    assert time.monotonic() - t0 < 5          # no espera los 30 s
    assert lab.CAM in devs                    # lo capturado se conserva
    assert "detenida antes de tiempo" in caplog.text


def test_live_capture_ends_by_timeout(monkeypatch, caplog):
    from iot_scanner import sniffer
    caplog.set_level("INFO", logger="iot_scanner")
    monkeypatch.setattr(sniffer, "AsyncSniffer", _FakeAsyncSniffer)
    devs = sniffer.sniff_live("lab0", 0.2)
    assert lab.CAM in devs
    assert "detenida" not in caplog.text


def test_live_capture_reraises_errors(monkeypatch):
    from iot_scanner import sniffer

    class NoPermission(_FakeAsyncSniffer):
        fail_with = PermissionError("se necesita administrador")
    monkeypatch.setattr(sniffer, "AsyncSniffer", NoPermission)
    with pytest.raises(PermissionError):
        sniffer.sniff_live("lab0", 30)


def test_thread_border_router_rule():
    d = Device(mac="aa", mdns_services={"_meshcop._udp", "_trel._udp"})
    best = heuristics.classify(d)[0]
    assert best["label"] == "Border router Thread / controlador Matter"
    assert best["confidence"] == "alta"  # dos servicios mDNS específicos (3 + 3)


# ---------------- Hito 3 ----------------

def _labels(dev):
    return [c["label"] for c in dev.labels]


def test_camera_identified_high_confidence(devices):
    best = devices[lab.CAM].labels[0]
    assert best["label"] == "Cámara IP / NVR"
    assert best["confidence"] == "alta"
    assert best["score"] >= 3


def test_other_devices_identified(devices):
    assert _labels(devices[lab.CAST])[0] == "Chromecast / Smart TV"
    assert _labels(devices[lab.PLUG])[0] == "Enchufe / bombilla inteligente"
    assert "Dispositivo MQTT (sensor/actuador IoT)" in _labels(devices[lab.SENSOR])


def test_unknown_device_has_no_labels():
    d = Device(mac="00:11:22:33:44:55")
    assert heuristics.classify(d) == []


def test_labels_limited_and_sorted():
    d = Device(mac="aa", ports_src={554, 1883, 631, 445, 62078}, hostname="camera")
    labels = heuristics.classify(d)
    assert len(labels) <= 3
    assert [c["score"] for c in labels] == sorted((c["score"] for c in labels), reverse=True)


def _best(dev):
    labels = heuristics.classify(dev)
    return (labels[0]["label"], labels[0]["confidence"], labels[0]["score"]) if labels else None


def test_weights_specific_vs_generic_ports():
    # Un puerto propietario solo ya da confianza media; el 80 solo, baja
    assert _best(Device(mac="aa", ports_src={37777})) == ("Cámara IP / NVR", "media", 3)
    assert _best(Device(mac="aa", ports_src={80}))[1:] == ("baja", 1)


def test_vendor_alone_is_weak_evidence():
    # Fabricante ≠ tipo: un móvil Google o Samsung no pasa de "baja" como TV
    label, conf, score = _best(Device(mac="aa", vendor="Google, Inc."))
    assert (conf, score) == ("baja", 1)
    ev = heuristics.classify(Device(mac="aa", vendor="Google, Inc."))[0]["evidence"]
    assert ev == ["fabricante 'Google' (+1)"]


def test_text_regex_needs_word_start():
    assert heuristics.classify(Device(mac="aa", hostname="despacho-pc")) == []
    assert _best(Device(mac="aa", hostname="ESP_32AB12"))[0] == "Dispositivo MQTT (sensor/actuador IoT)"
    assert _best(Device(mac="aa", banners={"SSDP:Linux UPnP/1.0 IPCamera"}))[0] == "Cámara IP / NVR"


def test_same_port_served_and_client_counts_once():
    labels = heuristics.classify(Device(mac="aa", ports_src={1900}, ports_dst={1900}))
    upnp = next(c for c in labels if c["label"] == "Dispositivo UPnP / multimedia")
    assert upnp["evidence"] == ["sirve puerto 1900 (+1)"]


def test_weights_do_not_hide_alerts():
    # El 80 pesa poco para identificar, pero la alerta de seguridad sigue saliendo
    d = Device(mac="aa", ip="192.168.1.99", ports_src={80})
    assert any(a["port"] == 80 for a in report.build_alerts({"aa": d}))


# ---------------- Hito 4 ----------------

def test_alerts(devices):
    alerts = report.build_alerts(devices)
    keys = {(a["mac"], a["port"]) for a in alerts}
    assert (lab.CAM, 23) in keys and (lab.CAM, 554) in keys
    assert (lab.SENSOR, 1883) in keys
    assert (lab.EVIL, 1900) in keys
    assert alerts[0]["severity"] == "ALTA"


def test_summary(devices):
    s = report.build_summary(devices, {"mode": "test"})
    assert s["device_count"] == 6
    assert s["mode"] == "test"
    assert dict(s["top_protocols"])["UDP"] >= 3


def test_export_json_csv(devices, tmp_path, capsys):
    summary = report.build_summary(devices)
    jp, cp = tmp_path / "r.json", tmp_path / "r.csv"
    report.export_json(devices, summary, jp)
    report.export_csv(devices, cp)

    data = json.loads(jp.read_text(encoding="utf-8"))
    assert len(data["devices"]) == 6
    assert data["summary"]["alerts"]

    rows = list(csv.DictReader(cp.open(encoding="utf-8-sig"), delimiter=";"))
    assert len(rows) == 6
    # Ninguna celda debe empezar por un carácter de fórmula
    for r in rows:
        for v in r.values():
            assert not v[:1] in ("=", "+", "@")

    report.print_table(devices)
    report.print_summary(summary)
    out = capsys.readouterr().out
    assert "Cámara IP" in out and "Alertas" in out


def test_cli_pcap(tmp_path, capsys):
    from scapy.all import wrpcap
    import net_device_scanner
    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), lab.lab_packets())
    out_json = tmp_path / "o.json"
    assert net_device_scanner.main(["--pcap", str(pcap), "-o", str(out_json)]) == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["summary"]["mode"] == "pcap"
    assert data["summary"]["device_count"] == 6


# ---------------- Mejoras propuestas por Qwen ----------------

@pytest.fixture
def default_rules():
    yield
    heuristics.use_rules()   # cada test deja las reglas por defecto


def test_rules_load_from_json(default_rules):
    rules = heuristics.use_rules()
    assert len(rules) == 15 and rules[0].label == "Cámara IP / NVR"
    assert 37777 in heuristics.STRONG_PORTS and 80 in heuristics.WEAK_PORTS
    assert heuristics.CONFIDENCE_LEVELS[0] == (5, "alta")


def test_custom_rules_file(tmp_path, default_rules):
    custom = tmp_path / "reglas.json"
    custom.write_text(json.dumps({
        "weights": {"strong_ports": [4242]},
        "confidence_levels": [{"min_score": 1, "label": "baja"}],
        "rules": [{"label": "Mi sensor", "served_ports": [4242], "text": "sensorcasa"}],
    }), encoding="utf-8")
    heuristics.use_rules(custom)
    best = heuristics.classify(Device(mac="aa", ports_src={4242}, hostname="sensorcasa-1"))[0]
    assert (best["label"], best["score"]) == ("Mi sensor", 5)


@pytest.mark.parametrize("rule, error", [
    ({"label": "X", "servedports": [80]}, "campos desconocidos"),
    ({"label": "X", "served_ports": [70000]}, "puertos"),
    ({"label": "X", "text": "(sin cerrar"}, "expresión regular no válida"),
    ({"served_ports": [80]}, "label"),
])
def test_invalid_rules_are_rejected(tmp_path, default_rules, rule, error):
    bad = tmp_path / "malas.json"
    bad.write_text(json.dumps({"confidence_levels": [{"min_score": 1, "label": "baja"}],
                               "rules": [rule]}), encoding="utf-8")
    with pytest.raises(ValueError, match=error):
        heuristics.use_rules(bad)


def test_cli_logging_to_file_keeps_stdout_clean(tmp_path, capsys):
    from scapy.all import wrpcap
    import net_device_scanner
    pcap, logf = tmp_path / "lab.pcap", tmp_path / "scanner.log"
    wrpcap(str(pcap), lab.lab_packets())
    assert net_device_scanner.main(["--pcap", str(pcap), "--log", str(logf)]) == 0
    captured = capsys.readouterr()
    assert "Cámara IP" in captured.out             # la tabla sigue en stdout
    assert "paquetes procesados" not in captured.out
    assert "[*]" in captured.err                   # el progreso va a stderr
    text = logf.read_text(encoding="utf-8")
    assert "DEBUG" in text and "Dispositivo nuevo por escucha pasiva" in text


def test_anonymize_hides_identifiers(devices):
    meta = {"mode": "pcap", "pcap": r"C:\Users\alguien\capturas\lab.pcap", "iface": "eth0"}
    anon, anon_meta = report.anonymize(devices, meta)
    dump = json.dumps([d.to_dict() for d in anon.values()]) + json.dumps(anon_meta)
    for real in (lab.CAM, "192.168.1.10", "fe80::daa0:11ff:fe00:6", "Chromecast-Salon",
                 "HIKVISION Entrada", "alguien", "eth0"):
        assert real not in dump
    cam = next(d for d in anon.values() if d.labels and d.labels[0]["label"] == "Cámara IP / NVR")
    assert cam.mac.startswith("mac-") and cam.ip.startswith("ip-")
    # Lo técnico se conserva; de los dominios, solo el registrable (eTLD+1), también en las evidencias
    assert cam.dns_queries == {"hik-connect.com"} and 554 in cam.ports_src
    assert any(e.startswith("consulta hik-connect.com") for e in cam.labels[0]["evidence"])
    assert "dev.hik-connect.com" not in json.dumps([d.to_dict() for d in anon.values()])
    assert anon_meta["anonymized"] and anon_meta["pcap"] == "lab.pcap"
    for path in ("/home/alguien/lab.pcap", "lab.pcap"):   # rutas de Linux y sin carpeta
        assert report.anonymize({}, {"pcap": path})[1]["pcap"] == "lab.pcap"
    assert devices[lab.CAM].ip == "192.168.1.10"                               # el original no cambia


def test_anonymize_is_consistent_but_not_reversible(devices):
    anon, meta = report.anonymize(devices)
    summary = report.build_summary(anon, meta)
    macs = set(anon)
    assert {a["mac"] for a in summary["alerts"]} <= macs      # alertas con los mismos seudónimos
    again, _ = report.anonymize(devices)
    assert macs.isdisjoint(again)                             # otra clave aleatoria, otros seudónimos
    fixed = report.make_pseudonymizer(b"k" * 32)
    assert fixed("ip", "192.168.1.10") == fixed("ip", "192.168.1.10") != fixed("ip", "192.168.1.11")


def test_cli_anonymize_exports(tmp_path):
    from scapy.all import wrpcap
    import net_device_scanner
    pcap, out_json, out_csv = tmp_path / "lab.pcap", tmp_path / "o.json", tmp_path / "o.csv"
    wrpcap(str(pcap), lab.lab_packets())
    assert net_device_scanner.main(["--pcap", str(pcap), "--anonymize",
                                    "-o", str(out_json), "--csv", str(out_csv)]) == 0
    for path in (out_json, out_csv):
        text = path.read_text(encoding="utf-8-sig")
        assert lab.CAM not in text and "192.168.1.10" not in text
    assert json.loads(out_json.read_text(encoding="utf-8"))["summary"]["anonymized"] is True


def test_arp_scan_uses_interval(monkeypatch):
    seen = {}

    def fake_srp(pkt, **kwargs):
        seen.update(kwargs)
        return [], []
    monkeypatch.setattr(discovery, "srp", fake_srp)
    discovery.arp_scan("192.168.1.0/24", "lab0", inter=0.05)
    assert seen["inter"] == 0.05
    discovery.arp_scan("192.168.1.0/24", "lab0")
    assert seen["inter"] == discovery.DEFAULT_ARP_INTERVAL


def test_arp_interval_validated():
    import net_device_scanner
    assert net_device_scanner.parse_args(["--arp-interval", "0"]).arp_interval == 0
    with pytest.raises(SystemExit):
        net_device_scanner.parse_args(["--arp-interval", "5"])


def test_synthetic_traffic_covers_every_rule():
    # Propuesta de Qwen: el tráfico sintético debe ejercitar al menos el 80 % de las reglas.
    # Con el laboratorio principal y los dispositivos extra se cubren todas.
    s = PassiveSniffer()
    for pkt in lab.lab_packets() + lab.extra_rule_packets():
        s.handle_packet(pkt)
    heuristics.classify_all(s.devices)
    for mac, expected in lab.EXTRA_EXPECTED.items():
        assert s.devices[mac].labels[0]["label"] == expected
    hit = {c["label"] for d in s.devices.values() for c in d.labels}
    labels = {r.label for r in heuristics.RULES}
    assert len(hit & labels) / len(labels) >= 0.8
    assert hit >= labels   # hoy, el 100 %


# ---------------- Registros TXT de mDNS (modelo y firmware) ----------------

def test_txt_model_and_firmware(devices):
    cast, sensor = devices[lab.CAST], devices[lab.SENSOR]
    assert cast.models == {"Chromecast"}
    assert "md=Chromecast" in cast.mdns_txt and "ve=05" in cast.mdns_txt
    assert not cast.firmware                     # ve = versión del protocolo, no del firmware
    assert sensor.firmware == {"2024.6.1"}       # ESPHome: version=
    assert "platform=ESP32" in sensor.mdns_txt


def test_txt_format_version_is_not_firmware():
    s = PassiveSniffer()
    for pkt in lab.extra_rule_packets():
        s.handle_packet(pkt)
    printer = s.devices[lab.PRINTER]
    assert printer.models == {"Brother HL-L2350DW series"}   # ty= y product=(...) se unifican
    assert not printer.firmware                              # txtvers=1 no es firmware


def test_txt_model_counts_as_strong_own_text():
    # El modelo que anuncia el propio equipo pesa más que un hostname (+3 frente a +2)
    d = Device(mac="aa", vendor="desconocido", models={"Chromecast Ultra"})
    best = heuristics.classify(d)[0]
    assert best["label"] == "Chromecast / Smart TV"
    assert "modelo 'Chromecast' (+3)" in best["evidence"]
    d = Device(mac="bb", vendor="desconocido", hostname="Chromecast-Salon")
    assert "texto 'Chromecast' (+2)" in heuristics.classify(d)[0]["evidence"]


def test_txt_hostile_and_malformed():
    from scapy.all import DNS, DNSRR, IP, UDP, Ether
    mac = "00:11:22:00:00:90"
    pairs = [b"md=<script>x</script>", b"ver=1.0;rm -rf /\x1b[31m", b"=sinclave", b"solo_clave",
             b"MODEL=Mayus"] + [f"k{i}=v".encode() for i in range(100)]
    pkt = (Ether(src=mac) / IP(src="192.168.1.90", dst="224.0.0.251") / UDP(sport=5353, dport=5353) /
           DNS(qr=1, an=[DNSRR(rrname="x._http._tcp.local.", type="TXT", rdata=pairs)]))
    dev = _sniff(pkt)[mac]
    assert all(c not in t for t in dev.mdns_txt | dev.models | dev.firmware for c in "<>;" + chr(27))
    assert "solo_clave" in dev.mdns_txt                     # clave sin valor (booleana en DNS-SD)
    assert "Mayus" in dev.models                            # las claves no distinguen mayúsculas
    assert len(dev.mdns_txt) <= 32                          # tope de pares por registro


def test_anonymize_drops_identifying_txt(devices):
    anon, _ = report.anonymize(devices)
    cast = next(d for d in anon.values() if d.vendor.startswith("Google"))
    sensor = next(d for d in anon.values() if d.vendor.startswith("Espressif"))
    assert "md=Chromecast" in cast.mdns_txt and "ve=05" in cast.mdns_txt
    assert not any(t.startswith(("id=", "fn=")) for t in cast.mdns_txt)
    assert "version=2024.6.1" in sensor.mdns_txt
    assert not any(t.startswith(("mac=", "friendly_name=")) for t in sensor.mdns_txt)
    assert cast.models == {"Chromecast"} and sensor.firmware == {"2024.6.1"}   # lo técnico se queda


def test_ignore_mac_excludes_own_laptop_when_reading_pcap(tmp_path):
    from scapy.all import wrpcap
    from iot_scanner import sniffer
    pcap = tmp_path / "c.pcap"
    wrpcap(str(pcap), lab.lab_packets())
    assert lab.CAM in sniffer.sniff_pcap(str(pcap))
    devs = sniffer.sniff_pcap(str(pcap), ignore_macs=[lab.CAM.upper().replace(":", "-")])
    assert lab.CAM not in devs and lab.CAST in devs
