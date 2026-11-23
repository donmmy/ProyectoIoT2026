"""
Hito 6 — Evaluar la identificación frente a la verdad del laboratorio.

Dos pasos:

1. Plantilla: a partir de un informe JSON se genera un CSV con una fila por dispositivo y la
   columna `tipo_real` vacía, que rellena el analista (sabe qué es cada aparato de su red).
       python -m iot_scanner.evaluate informe.json --plantilla verdad.csv

2. Evaluación: se cruza el informe con esa verdad.
       python -m iot_scanner.evaluate informe.json verdad.csv [--markdown] [--json res.json]

`tipo_real` es una etiqueta de las reglas ("Cámara IP / NVR"...) u "Otro" si el aparato es de
un tipo que las reglas no cubren (ahí lo correcto es que el escáner no lo identifique). Una
fila sin `tipo_real` no se evalúa.

Resultado de cada dispositivo (se compara la etiqueta más probable, la primera):
    acierto            el tipo real coincide con la etiqueta
    fallo              las reglas cubren el tipo real, pero la etiqueta es otra
    no identificado    las reglas cubren el tipo real, pero no hubo etiqueta (falso negativo)
    falso positivo     tipo "Otro", pero el escáner le puso una etiqueta
    rechazo correcto   tipo "Otro" y sin etiqueta
    no visto           está en la verdad pero no en el informe (no habló durante la captura)

Métricas: exactitud (aciertos + rechazos correctos entre los vistos), exactitud en las 3
etiquetas candidatas, precisión / exhaustividad / F1 por regla (una regla contra las demás) y
exactitud por nivel de confianza, que dice si "alta" acierta de verdad más que "baja": es lo
que hace falta para calibrar pesos y umbrales del Hito 3.
"""

import argparse
import csv
import json
import logging
import sys
from collections import Counter

from . import heuristics
from .logsetup import setup_logging
from .report import _csv_safe

log = logging.getLogger(__name__)

OTHER = "Otro"
NONE = "Sin identificar"
OUTCOMES = ("acierto", "fallo", "no identificado", "falso positivo", "rechazo correcto", "no visto")
TEMPLATE_FIELDS = ["mac", "ip", "fabricante", "hostname", "tipo_probable", "confianza", "tipo_real", "notas"]


# ----------------------------------------------------------------------
# Entrada
# ----------------------------------------------------------------------

def load_report(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("summary", {}).get("anonymized"):
        log.warning("El informe está anonimizado: las MAC son seudónimos y la verdad debe usar los "
                    "mismos (mejor evaluar sobre un informe sin --anonymize, en local).")
    return {d["mac"].lower(): d for d in data.get("devices", [])}


def _top(dev):
    return dev["labels"][0] if dev.get("labels") else None


def write_template(devices, path):
    """CSV con una fila por dispositivo para rellenar `tipo_real`."""
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=TEMPLATE_FIELDS, delimiter=";")
        w.writeheader()
        for mac, d in sorted(devices.items()):
            best = _top(d) or {}
            row = {"mac": mac, "ip": d.get("ip") or "", "fabricante": d.get("vendor", ""),
                   "hostname": d.get("hostname") or "", "tipo_probable": best.get("label", ""),
                   "confianza": best.get("confidence", ""), "tipo_real": "", "notas": ""}
            # Hostname y fabricante vienen de la red: se escapan como en el CSV del informe
            w.writerow({k: _csv_safe(v) for k, v in row.items()})
    log.info("Plantilla con %d dispositivos en %s: rellena la columna tipo_real "
             "(una etiqueta de las reglas u '%s').", len(devices), path, OTHER)


def load_truth(path, labels):
    """{mac: tipo_real}; error si un tipo no es una etiqueta de las reglas ni 'Otro'."""
    valid = set(labels) | {OTHER}
    truth = {}
    with open(path, newline="", encoding="utf-8-sig") as f:
        for n, row in enumerate(csv.DictReader(f, delimiter=";"), start=2):
            mac = (row.get("mac") or "").strip().lower()
            real = (row.get("tipo_real") or "").strip()
            if not mac or not real:
                continue
            if real not in valid:   # una errata no debe contar como "otro tipo"
                raise ValueError(f"{path}, línea {n}: tipo_real '{real}' no es una etiqueta de las reglas "
                                 f"ni '{OTHER}'. Válidas: {', '.join(sorted(valid))}")
            truth[mac] = real
    if not truth:
        raise ValueError(f"{path}: ninguna fila tiene tipo_real")
    return truth


# ----------------------------------------------------------------------
# Evaluación
# ----------------------------------------------------------------------

def _outcome(real, pred):
    if real == OTHER:
        return "rechazo correcto" if pred is None else "falso positivo"
    if pred is None:
        return "no identificado"
    return "acierto" if pred == real else "fallo"


def _ratio(a, b):
    return round(a / b, 3) if b else None


def evaluate(devices, truth, labels):
    rows = []
    for mac, real in sorted(truth.items()):
        dev = devices.get(mac)
        if dev is None:
            rows.append({"mac": mac, "real": real, "pred": None, "confidence": None,
                         "in_top3": False, "outcome": "no visto"})
            continue
        best = _top(dev)
        pred = best["label"] if best else None
        candidates = [c["label"] for c in dev.get("labels", [])]
        rows.append({"mac": mac, "real": real, "pred": pred, "confidence": best["confidence"] if best else None,
                     "in_top3": real in candidates or (real == OTHER and not candidates),
                     "outcome": _outcome(real, pred)})

    seen = [r for r in rows if r["outcome"] != "no visto"]
    outcomes = Counter(r["outcome"] for r in rows)
    correct = outcomes["acierto"] + outcomes["rechazo correcto"]

    per_label = {}
    for label in labels:
        tp = sum(1 for r in seen if r["pred"] == label and r["real"] == label)
        fp = sum(1 for r in seen if r["pred"] == label and r["real"] != label)
        fn = sum(1 for r in seen if r["real"] == label and r["pred"] != label)
        if tp + fp + fn == 0:
            continue                      # regla sin dispositivos reales ni etiquetas: nada que medir
        precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
        f1 = (round(2 * precision * recall / (precision + recall), 3)
              if precision is not None and recall is not None and precision + recall else None)
        per_label[label] = {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1}

    per_confidence = {}
    for level in ("alta", "media", "baja"):
        group = [r for r in seen if r["confidence"] == level]
        if group:
            ok = sum(1 for r in group if r["outcome"] == "acierto")
            per_confidence[level] = {"n": len(group), "aciertos": ok, "exactitud": _ratio(ok, len(group))}

    return {
        "devices": rows,
        "evaluated": len(rows),
        "seen": len(seen),
        "outcomes": {k: outcomes.get(k, 0) for k in OUTCOMES},
        "accuracy": _ratio(correct, len(seen)),
        "top3_accuracy": _ratio(sum(1 for r in seen if r["in_top3"]), len(seen)),
        "per_label": per_label,
        "per_confidence": per_confidence,
        "confusion": sorted(Counter((r["real"], r["pred"] or NONE) for r in seen).items(),
                            key=lambda kv: (-kv[1], kv[0])),
    }


# ----------------------------------------------------------------------
# Salida
# ----------------------------------------------------------------------

def _pct(x):
    return "-" if x is None else f"{x * 100:.0f} %"


def format_result(res, markdown=False):
    lines = []

    def table(head, rows):
        if markdown:
            lines.append("| " + " | ".join(head) + " |")
            lines.append("|" + "---|" * len(head))
            lines.extend("| " + " | ".join(map(str, r)) + " |" for r in rows)
        else:
            widths = [max(len(str(x)) for x in col) for col in zip(head, *rows)]
            for r in [head, *rows]:
                lines.append("   " + "  ".join(str(x).ljust(w) for x, w in zip(r, widths)))
        lines.append("")

    lines += [f"Dispositivos en la verdad: {res['evaluated']} (vistos en el informe: {res['seen']})",
              f"Exactitud: {_pct(res['accuracy'])}   en las 3 candidatas: {_pct(res['top3_accuracy'])}", ""]
    table(["Resultado", "Dispositivos"], [(k, v) for k, v in res["outcomes"].items()])
    if res["per_label"]:
        table(["Regla", "TP", "FP", "FN", "Precisión", "Exhaustividad", "F1"],
              [(label, m["tp"], m["fp"], m["fn"], _pct(m["precision"]), _pct(m["recall"]), _pct(m["f1"]))
               for label, m in sorted(res["per_label"].items())])
    if res["per_confidence"]:
        table(["Confianza", "Etiquetados", "Aciertos", "Exactitud"],
              [(level, m["n"], m["aciertos"], _pct(m["exactitud"])) for level, m in res["per_confidence"].items()])
    errors = [(real, pred, n) for (real, pred), n in res["confusion"] if real != pred
              and not (real == OTHER and pred == NONE)]
    if errors:
        table(["Tipo real", "Etiqueta del escáner", "Veces"], errors)
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description="Evalúa un informe del escáner frente a la verdad del laboratorio")
    p.add_argument("informe", help="Informe JSON del escáner (-o)")
    p.add_argument("verdad", nargs="?", help="CSV con mac;tipo_real (si no se da, usar --plantilla)")
    p.add_argument("--plantilla", metavar="CSV", help="Genera la plantilla de verdad a partir del informe")
    p.add_argument("--rules", help="Fichero de reglas usado en el análisis (por defecto rules.json)")
    p.add_argument("--markdown", action="store_true", help="Tablas en Markdown (para la memoria)")
    p.add_argument("--json", metavar="FICHERO", help="Guarda el resultado completo en JSON")
    args = p.parse_args(argv)
    if not args.plantilla and not args.verdad:
        p.error("indica el CSV de verdad o --plantilla para generarlo")
    setup_logging()

    devices = load_report(args.informe)
    if args.plantilla:
        write_template(devices, args.plantilla)
        return 0
    labels = [r.label for r in (heuristics.load_rules(args.rules)[0] if args.rules else heuristics.RULES)]
    res = evaluate(devices, load_truth(args.verdad, labels), labels)
    print(format_result(res, markdown=args.markdown))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2, ensure_ascii=False)
        log.info("Resultado guardado en %s", args.json)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as e:
        log.error("Error: %s", e)
        sys.exit(1)
