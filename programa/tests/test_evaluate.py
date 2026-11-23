"""Hito 6: evaluación frente a la verdad (iot_scanner.evaluate) y marcas de tiempo."""

import csv
import json

import pytest
from scapy.all import ARP, Ether

from iot_scanner import evaluate, heuristics, report
from iot_scanner.device import Device, iso_time
from iot_scanner.sniffer import PassiveSniffer
from tests import lab_packets as lab

CAM, TV = "Cámara IP / NVR", "Chromecast / Smart TV"
LABELS = [r.label for r in heuristics.RULES]


def _dev(mac, *labels):
    """Dispositivo del informe con etiquetas [(label, confianza)]."""
    return {"mac": mac, "vendor": "x", "labels": [{"label": name, "confidence": c, "score": 3, "evidence": []}
                                                  for name, c in labels]}


DEVICES = {
    "aa:00:00:00:00:01": _dev("aa:00:00:00:00:01", (CAM, "alta")),                # acierto
    "aa:00:00:00:00:02": _dev("aa:00:00:00:00:02", (TV, "baja"), (CAM, "baja")),  # fallo, pero en las 3
    "aa:00:00:00:00:03": _dev("aa:00:00:00:00:03"),                                # no identificado
    "aa:00:00:00:00:04": _dev("aa:00:00:00:00:04", (TV, "media")),                # falso positivo
    "aa:00:00:00:00:05": _dev("aa:00:00:00:00:05"),                                # rechazo correcto
    "aa:00:00:00:00:06": _dev("aa:00:00:00:00:06", (TV, "alta")),                 # acierto
}
TRUTH = {"aa:00:00:00:00:01": CAM, "aa:00:00:00:00:02": CAM, "aa:00:00:00:00:03": CAM,
         "aa:00:00:00:00:04": evaluate.OTHER, "aa:00:00:00:00:05": evaluate.OTHER,
         "aa:00:00:00:00:06": TV, "aa:00:00:00:00:07": TV}                     # 07: no visto


def test_outcomes_and_metrics():
    res = evaluate.evaluate(DEVICES, TRUTH, LABELS)
    assert res["outcomes"] == {"acierto": 2, "fallo": 1, "no identificado": 1, "falso positivo": 1,
                               "rechazo correcto": 1, "no visto": 1}
    assert res["evaluated"] == 7 and res["seen"] == 6
    assert res["accuracy"] == round(3 / 6, 3)                 # 2 aciertos + 1 rechazo correcto
    assert res["top3_accuracy"] == round(4 / 6, 3)            # + el fallo que estaba de 2.ª candidata
    cam, tv = res["per_label"][CAM], res["per_label"][TV]
    assert (cam["tp"], cam["fp"], cam["fn"]) == (1, 0, 2) and cam["precision"] == 1.0
    assert (tv["tp"], tv["fp"], tv["fn"]) == (1, 2, 0) and tv["recall"] == 1.0
    assert tv["f1"] == round(2 * (1 / 3) * 1 / ((1 / 3) + 1), 3)
    assert "Impresora" not in res["per_label"]                # sin datos: no se mide
    assert res["per_confidence"]["alta"] == {"n": 2, "aciertos": 2, "exactitud": 1.0}
    assert res["per_confidence"]["baja"]["exactitud"] == 0.0
    assert ((CAM, TV), 1) in res["confusion"]


def test_format_text_and_markdown():
    res = evaluate.evaluate(DEVICES, TRUTH, LABELS)
    text = evaluate.format_result(res)
    assert "Exactitud: 50 %" in text and "falso positivo" in text and CAM in text
    md = evaluate.format_result(res, markdown=True)
    assert "| Regla | TP | FP | FN |" in md and "|---|" in md


def test_template_roundtrip_and_formula_escape(tmp_path):
    devices = {"aa:00:00:00:00:01": {**_dev("aa:00:00:00:00:01", (CAM, "alta")),
                                     "hostname": "=HYPERLINK(1)", "ip": "10.0.0.1"}}
    path = tmp_path / "verdad.csv"
    evaluate.write_template(devices, path)
    rows = list(csv.DictReader(path.open(encoding="utf-8-sig"), delimiter=";"))
    assert rows[0]["tipo_probable"] == CAM and rows[0]["tipo_real"] == ""
    assert rows[0]["hostname"].startswith("'=")              # sin inyección de fórmulas
    with pytest.raises(ValueError, match="ninguna fila"):
        evaluate.load_truth(path, LABELS)                     # aún sin rellenar


def test_truth_validation(tmp_path):
    path = tmp_path / "verdad.csv"
    path.write_text("mac;tipo_real\nAA:00:00:00:00:01;Cámara IP / NVR\naa:00:00:00:00:02;\n"
                    "aa:00:00:00:00:03;Otro\n", encoding="utf-8-sig")
    assert evaluate.load_truth(path, LABELS) == {"aa:00:00:00:00:01": CAM, "aa:00:00:00:00:03": "Otro"}
    path.write_text("mac;tipo_real\naa:00:00:00:00:01;Camara IP\n", encoding="utf-8-sig")
    with pytest.raises(ValueError, match="Camara IP"):       # errata: no cuenta como "otro"
        evaluate.load_truth(path, LABELS)


def test_on_synthetic_lab(tmp_path, capsys):
    s = PassiveSniffer()
    for pkt in lab.lab_packets() + lab.extra_rule_packets():
        s.handle_packet(pkt)
    heuristics.classify_all(s.devices)
    rep = tmp_path / "informe.json"
    report.export_json(s.devices, report.build_summary(s.devices), rep)
    truth = tmp_path / "verdad.csv"
    rows = [(mac, label) for mac, label in lab.EXTRA_EXPECTED.items()] + [(lab.EVIL, "Otro")]
    truth.write_text("mac;tipo_real\n" + "\n".join(f"{m};{t}" for m, t in rows) + "\n", encoding="utf-8-sig")

    out_json = tmp_path / "res.json"
    assert evaluate.main([str(rep), str(truth), "--markdown", "--json", str(out_json)]) == 0
    res = json.loads(out_json.read_text(encoding="utf-8"))
    assert res["outcomes"]["acierto"] == len(lab.EXTRA_EXPECTED)   # todas las reglas restantes aciertan
    assert res["outcomes"]["falso positivo"] == 1                  # el de hostname malicioso
    assert "| Resultado | Dispositivos |" in capsys.readouterr().out


def test_cli_template_and_errors(tmp_path, caplog, monkeypatch):
    monkeypatch.setattr(evaluate, "setup_logging", lambda: None)   # que caplog vea los avisos
    rep = tmp_path / "informe.json"
    rep.write_text(json.dumps({"summary": {"anonymized": True}, "devices": [DEVICES["aa:00:00:00:00:01"]]}),
                   encoding="utf-8")
    assert evaluate.main([str(rep), "--plantilla", str(tmp_path / "v.csv")]) == 0
    assert "anonimizado" in caplog.text
    with pytest.raises(SystemExit):
        evaluate.main([str(rep)])                             # ni verdad ni --plantilla


# ---------------- Marcas de tiempo ----------------

def test_first_and_last_seen():
    s = PassiveSniffer()
    for t in (1763573404.0, 1763573409.5, 1763573406.0):      # fuera de orden: vale el mínimo y el máximo
        pkt = Ether(src="aa:00:00:00:00:09") / ARP(psrc="10.0.0.9")
        pkt.time = t
        s.handle_packet(pkt)
    dev = s.devices["aa:00:00:00:00:09"]
    assert (dev.first_seen, dev.last_seen) == (1763573404.0, 1763573409.5)
    d = dev.to_dict()
    assert d["first_seen"] == iso_time(1763573404.0) and d["first_seen"].startswith("2025-11-19")
    assert iso_time(0)                                        # 1970: no rompe (UTC si hace falta)


def test_times_in_csv_and_none():
    assert iso_time(None) is None
    dev = Device(mac="aa:00:00:00:00:0a")
    dev.seen(None)
    assert dev.first_seen is None and dev.to_dict()["first_seen"] is None
    dev.seen(1700000000)
    assert dev.to_dict()["first_seen"].startswith("2023-11-1")
