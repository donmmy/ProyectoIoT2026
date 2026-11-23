"""Informe visual HTML (propuesta de Qwen): contenido, seguridad (XSS/CSP) y GUI."""

import os
import re

import pytest

import gui
import net_device_scanner as cli
from iot_scanner import heuristics, report, visual
from iot_scanner.device import Device
from iot_scanner.sniffer import PassiveSniffer
from tests import lab_packets as lab

HOSTILE = '<script>alert("xss")</script>'


@pytest.fixture
def devices():
    s = PassiveSniffer()
    for i, pkt in enumerate(lab.lab_packets() + lab.extra_rule_packets()):
        pkt.time = 1763573400.0 + i          # horas realistas y crecientes
        s.handle_packet(pkt)
    heuristics.classify_all(s.devices)
    return s.devices


def _html(devices):
    return visual.build_html(devices, report.build_summary(devices, {"mode": "pcap", "pcap": "lab.pcap"}))


def test_sections_and_counts(devices):
    page = _html(devices)
    for title in ("Dispositivos por tipo probable", "Riesgo por dispositivo", "Alertas por severidad",
                  "Línea de tiempo", "Tabla con todos los dispositivos"):
        assert title in page
    assert f"<b>{len(devices)}</b><span>dispositivos</span>" in page
    assert "▲ ALTO" in page                         # el estado lleva icono + texto, no solo color
    assert page.count("<svg") >= 4


def test_unknown_is_gray_and_last():
    devs = {"aa": Device(mac="aa", labels=[{"label": "Impresora", "confidence": "alta", "score": 5,
                                            "evidence": []}]),
            "bb": Device(mac="bb"), "cc": Device(mac="cc")}
    svg = visual.types_chart(devs)
    assert svg.index("Impresora") < svg.index(visual.UNKNOWN)
    assert 'class="bar neutral"' in svg and 'class="bar s1"' in svg


def test_hostile_text_is_escaped_and_scripts_blocked():
    # Texto hostil SIN pasar por el saneado del sniffer (p. ej. un JSON manipulado)
    dev = Device(mac="aa:bb:cc:00:00:01", ip="10.0.0.1", hostname=HOSTILE,
                 vendor='"><img src=x onerror=alert(1)>', first_seen=1763573400.0, last_seen=1763573410.0,
                 labels=[{"label": HOSTILE, "confidence": "alta", "score": 5, "evidence": []}])
    page = _html({dev.mac: dev})
    assert "<script" not in page.lower()
    assert "<img" not in page.lower()                      # la etiqueta queda como texto, no como HTML
    assert "&lt;script&gt;" in page and "&quot;&gt;&lt;img" in page
    # Y aunque se colara algo: la página prohíbe cualquier script
    assert re.search(r'Content-Security-Policy" content="default-src \'none\'', page)


def test_no_external_resources(devices):
    page = _html(devices)
    assert not re.search(r'(src|href)\s*=\s*["\']?https?:', page)   # sin CDN ni fuentes de internet
    assert "@import" not in page


def test_timeline(devices):
    page = _html(devices)
    assert "primer paquete" in page and "<title>" in page   # tooltip nativo con las horas
    assert page.count("<circle") + page.count('class="bar s1"') >= len(devices) - 1
    old = {"aa": Device(mac="aa")}                              # informe sin horas
    assert "no tiene horas" in visual.timeline_section(old)
    single = Device(mac="bb", first_seen=1763573400.0, last_seen=1763573400.0)
    assert "<circle" in visual.timeline_svg([("dispositivo", single)], 1763573400.0, 1763573460.0, "t")  # punto


def test_nice_max():
    assert visual._nice_max(1) == 2 and visual._nice_max(62) == 80 and visual._nice_max(7) == 8


def test_cli_html(tmp_path):
    from scapy.all import wrpcap
    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), lab.lab_packets())
    out = tmp_path / "informe.html"
    assert cli.main(["--pcap", str(pcap), "--html", str(out), "--anonymize"]) == 0
    page = out.read_text(encoding="utf-8")
    assert "anonimizado" in page and lab.CAM not in page        # respeta --anonymize


def test_gui_temp_file_is_removed_on_close(tmp_path):
    try:
        root = gui.tk.Tk()
    except gui.tk.TclError:
        pytest.skip("sin pantalla disponible")
    root.withdraw()
    from scapy.all import wrpcap
    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), lab.lab_packets())
    app = gui.ScannerApp(root)
    app._finish(*gui.run_analysis(gui.build_argv("pcap", pcap=str(pcap))))
    assert str(app.charts_btn["state"]) == "normal"
    path = app._show_charts(open_browser=False)
    assert os.path.exists(path) and "Informe visual" in open(path, encoding="utf-8").read()
    app._on_close()                                              # cierra la ventana
    assert not os.path.exists(path)


def test_ticks_and_relative_time():
    assert visual._ticks(2) == [0, 1, 2]                     # sin "0 0 1 1 2"
    assert visual._ticks(80) == [0, 20, 40, 60, 80]
    assert visual._rel(2.5, 5) == "+2,5 s" and visual._rel(30, 60) == "+30 s" and visual._rel(600, 900) == "+10 min"


def test_source_without_user_path(devices):
    meta = {"mode": "pcap", "pcap": r"C:\Users\alguien\lab.pcap"}
    page = visual.build_html(devices, report.build_summary(devices, meta))
    assert "lab.pcap" in page and "alguien" not in page
