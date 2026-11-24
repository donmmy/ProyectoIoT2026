# tiempo_deteccion.py: paquetes propios de cada dispositivo hasta etiqueta, confianza y alerta
from tests.lab_packets import lab_packets
from iot_scanner.sniffer import PassiveSniffer
from iot_scanner.heuristics import classify
from iot_scanner.report import build_alerts

s, res = PassiveSniffer(), {}
for p in lab_packets():
    s.handle_packet(p)
    for mac, d in s.devices.items():
        classify(d)
        r = res.setdefault(mac, {})
        if d.labels:
            r.setdefault("etiqueta", d.packet_count)
            if d.labels[0]["confidence"] in ("media", "alta"):
                r.setdefault("media", d.packet_count)
            if d.labels[0]["confidence"] == "alta":
                r.setdefault("alta", d.packet_count)
        if build_alerts({mac: d}):
            r.setdefault("alerta", d.packet_count)
print(res)
