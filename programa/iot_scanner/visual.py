"""
Informe visual: una página HTML con gráficas en SVG (propuesta de Qwen, 2026-11-23).

Tres gráficas: tipos de dispositivo, riesgo y alertas, y línea de tiempo (primer y último
paquete de cada dispositivo). Más una tabla con los datos, para quien no pueda ver las gráficas.

Seguridad: hostnames, banners y fabricantes vienen de la red y un dispositivo hostil puede
meter "<script>" en su nombre. Dos barreras:
1. Todo texto se escapa con html.escape antes de entrar en el HTML o en el SVG.
2. La página no usa JavaScript: los tooltips son <title> de SVG, nativos del navegador. Así
   puede llevar una política CSP que prohíbe cualquier script, y aunque algo se colara sin
   escapar, el navegador no lo ejecutaría.
Tampoco carga nada de internet (ni librerías ni fuentes): funciona sin conexión.

Colores: paleta de referencia validada (modo claro y oscuro). Un tipo es una sola serie (un
solo color); el riesgo y las alertas usan los colores de estado, siempre con icono y texto.
"""

import html
import logging
import re
from collections import Counter
from datetime import datetime

from .device import iso_time
from .report import RISK_ORDER, SEVERITY_ORDER, build_risk

log = logging.getLogger(__name__)

UNKNOWN = "Sin identificar"
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"

# Icono + texto para cada estado: el color nunca va solo
RISK_STYLE = {"ALTO": ("critical", "▲"), "MEDIO": ("serious", "◆"), "BAJO": ("warning", "●")}
SEVERITY_STYLE = {"ALTA": ("critical", "▲"), "MEDIA": ("serious", "◆"), "BAJA": ("warning", "●")}

WIDTH = 820          # ancho de las gráficas (px del viewBox)
LABEL_W = 280        # columna de etiquetas a la izquierda
ROW_H = 26           # alto de cada barra / fila de la línea de tiempo
BAR_H = 16
HALF_WIDTH = 400     # gráficas en media columna (riesgo, alertas)
HALF_LABEL_W = 150

STYLE = """
.viz-root {
  color-scheme: light;
  --page: #f9f9f7; --surface-1: #fcfcfb; --text-primary: #0b0b0b; --text-secondary: #52514e;
  --muted: #898781; --grid: #e1e0d9; --axis: #c3c2b7; --border: rgba(11,11,11,0.10);
  --series-1: #2a78d6; --neutral: #898781;
  --critical: #d03b3b; --serious: #ec835a; --warning: #fab219;
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) .viz-root {
    color-scheme: dark;
    --page: #0d0d0d; --surface-1: #1a1a19; --text-primary: #f0efec; --text-secondary: #c3c2b7;
    --muted: #898781; --grid: #2c2c2a; --axis: #383835; --border: rgba(255,255,255,0.10);
    --series-1: #3987e5; --neutral: #898781;
  }
}
:root[data-theme="dark"] .viz-root {
  color-scheme: dark;
  --page: #0d0d0d; --surface-1: #1a1a19; --text-primary: #f0efec; --text-secondary: #c3c2b7;
  --muted: #898781; --grid: #2c2c2a; --axis: #383835; --border: rgba(255,255,255,0.10);
  --series-1: #3987e5; --neutral: #898781;
}
body { margin: 0; background: var(--page); }
.viz-root { background: var(--page); color: var(--text-primary);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; padding: 24px 16px; }
main { max-width: 900px; margin: 0 auto; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 0 0 2px; }
.sub, .note { color: var(--text-secondary); margin: 0 0 12px; }
.note { font-size: 13px; }
.card { background: var(--surface-1); border: 1px solid var(--border); border-radius: 8px;
  padding: 16px; margin: 16px 0; }
.tiles { display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0; }
.tile { background: var(--surface-1); border: 1px solid var(--border); border-radius: 8px;
  padding: 10px 14px; min-width: 120px; }
.tile b { display: block; font-size: 24px; font-variant-numeric: tabular-nums; }
.tile span { color: var(--text-secondary); font-size: 13px; }
svg { width: 100%; height: auto; display: block; }
svg text { fill: var(--text-primary); font: 12px system-ui, -apple-system, "Segoe UI", sans-serif; }
svg .muted { fill: var(--muted); }
svg .secondary { fill: var(--text-secondary); }
svg .grid { stroke: var(--grid); stroke-width: 1; }
svg .axis { stroke: var(--axis); stroke-width: 1; }
svg .s1 { fill: var(--series-1); } svg .neutral { fill: var(--neutral); }
svg .critical { fill: var(--critical); } svg .serious { fill: var(--serious); }
svg .warning { fill: var(--warning); }
svg .hit { fill: transparent; }
svg g.mark:hover rect.bar, svg g.mark:hover circle { opacity: .8; }
.legend { display: flex; flex-wrap: wrap; gap: 14px; margin: 8px 0 0; color: var(--text-secondary);
  font-size: 13px; }
.sw { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 6px;
  vertical-align: -1px; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
@media (max-width: 700px) { .two { grid-template-columns: 1fr; } }
details { margin-top: 8px; } summary { cursor: pointer; color: var(--text-secondary); }
table { border-collapse: collapse; width: 100%; font-size: 13px; margin-top: 8px; }
th, td { text-align: left; padding: 4px 8px; border-bottom: 1px solid var(--border); }
th { color: var(--text-secondary); font-weight: 600; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
"""


def esc(value):
    """Texto de la red -> seguro dentro de HTML y SVG (también entre comillas)."""
    return html.escape("" if value is None else str(value), quote=True)


def _name(dev):
    return dev.hostname or dev.ip or (sorted(dev.ipv6)[0] if dev.ipv6 else dev.mac)


def _type(dev):
    return dev.labels[0]["label"] if dev.labels else UNKNOWN


def _nice_max(n):
    for step in (1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000):
        if n <= step * 4:
            return step * 4 if n > step * 2 else step * 2
    return n


def _ticks(scale_max):
    """Marcas enteras y sin repetir: 0, 1, 2 para un máximo de 2; 0, 20, 40, 60, 80 para 80."""
    step = max(1, scale_max // 4)
    return list(range(0, scale_max + 1, step))


def bar_chart(rows, title, width=WIDTH, label_w=LABEL_W):
    """Barras horizontales [(etiqueta, valor, clase_css, icono, tooltip)] con el valor al final.

    `width` es el ancho del viewBox: en una media columna se usa uno más estrecho para que el
    SVG no se encoja y el texto siga siendo legible."""
    if not rows:
        return '<p class="note">Nada que mostrar.</p>'
    top = max(v for _, v, *_ in rows) or 1
    scale_max = _nice_max(top)
    plot_w = width - label_w - 40
    height = len(rows) * ROW_H + 24
    out = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}">']
    for tick in _ticks(scale_max):                        # rejilla recesiva
        x = label_w + plot_w * tick / scale_max
        out.append(f'<line class="grid" x1="{x:.1f}" y1="0" x2="{x:.1f}" y2="{height - 20}"/>')
        out.append(f'<text class="muted" x="{x:.1f}" y="{height - 4}" text-anchor="middle">{tick}</text>')
    out.append(f'<line class="axis" x1="{label_w}" y1="0" x2="{label_w}" y2="{height - 20}"/>')
    for i, (label, value, css, icon, tip) in enumerate(rows):
        y = i * ROW_H + (ROW_H - BAR_H) / 2
        w = max(plot_w * value / scale_max, 2)
        text = f"{icon} {label}" if icon else label
        out.append(f'<g class="mark"><title>{esc(tip)}</title>'
                   f'<rect class="hit" x="0" y="{i * ROW_H}" width="{width}" height="{ROW_H}"/>'
                   f'<text x="{label_w - 8}" y="{y + 12.5}" text-anchor="end">{esc(text)}</text>'
                   f'<rect class="bar {css}" x="{label_w}" y="{y:.1f}" width="{w:.1f}" height="{BAR_H}" rx="4"/>'
                   f'<text class="secondary" x="{label_w + w + 6:.1f}" y="{y + 12.5}">{value}</text></g>')
    out.append("</svg>")
    return "".join(out)


def types_chart(devices):
    counts = Counter(_type(d) for d in devices.values())
    known = sorted(((t, n) for t, n in counts.items() if t != UNKNOWN), key=lambda x: (-x[1], x[0]))
    rows = [(t, n, "s1", "", f"{t}: {n} dispositivos") for t, n in known]
    if counts.get(UNKNOWN):
        rows.append((UNKNOWN, counts[UNKNOWN], "neutral", "",
                     f"{UNKNOWN}: {counts[UNKNOWN]} (no anunciaron nada que lo identifique)"))
    return bar_chart(rows, "Dispositivos por tipo probable")


def risk_chart(risk, total):
    counts = Counter(r["level"] for r in risk)
    rows = [(level, counts[level], RISK_STYLE[level][0], RISK_STYLE[level][1],
             f"Riesgo {level}: {counts[level]} dispositivos")
            for level in sorted(RISK_STYLE, key=RISK_ORDER.get) if counts.get(level)]
    rest = total - len(risk)
    if rest:
        rows.append(("Sin alertas ni CVE", rest, "neutral", "○", f"Sin riesgo detectado: {rest}"))
    return bar_chart(rows, "Dispositivos por nivel de riesgo", width=HALF_WIDTH, label_w=HALF_LABEL_W)


def alerts_chart(alerts):
    counts = Counter(a["severity"] for a in alerts)
    rows = [(sev, counts[sev], SEVERITY_STYLE[sev][0], SEVERITY_STYLE[sev][1], f"Alertas {sev}: {counts[sev]}")
            for sev in sorted(SEVERITY_STYLE, key=SEVERITY_ORDER.get) if counts.get(sev)]
    return bar_chart(rows, "Alertas por severidad", width=HALF_WIDTH, label_w=HALF_LABEL_W)


def _rel(seconds, span):
    """Tiempo relativo al inicio de la captura: "+0,5 s", "+12 s", "+3 min"."""
    if span >= 180:
        return f"+{seconds / 60:.0f} min"
    return f"+{seconds:.1f} s".replace(".", ",") if span < 10 else f"+{seconds:.0f} s"


def timeline_svg(rows, t0, t1, title):
    """Un solo SVG: filas de cabecera (tipo) y una fila por dispositivo, con un único eje abajo.

    `rows` es una lista de ("cabecera", texto) o ("dispositivo", Device). Barra del primer al
    último paquete; un punto si se vio en un solo instante."""
    span = max(t1 - t0, 1e-6)
    plot_w = WIDTH - LABEL_W - 20
    height = len(rows) * ROW_H + 24
    x_of = (lambda t: LABEL_W + plot_w * (t - t0) / span)
    out = [f'<svg viewBox="0 0 {WIDTH} {height}" role="img" aria-label="{esc(title)}">']
    for k in range(5):
        x = x_of(t0 + span * k / 4)
        out.append(f'<line class="grid" x1="{x:.1f}" y1="0" x2="{x:.1f}" y2="{height - 20}"/>')
        out.append(f'<text class="muted" x="{x:.1f}" y="{height - 4}" text-anchor="middle">'
                   f'{esc(_rel(span * k / 4, span))}</text>')
    for i, (kind, item) in enumerate(rows):
        y = i * ROW_H + ROW_H / 2
        if kind == "cabecera":
            out.append(f'<text x="4" y="{y + 4}" font-weight="600">{esc(item)}</text>')
            continue
        d = item
        a, b = x_of(d.first_seen), x_of(d.last_seen or d.first_seen)
        css = "neutral" if not d.labels else "s1"
        dur = (d.last_seen or d.first_seen) - d.first_seen
        tip = (f"{_name(d)} ({d.mac}) - {_type(d)}\nprimer paquete {iso_time(d.first_seen)}\n"
               f"último paquete {iso_time(d.last_seen)}\n{dur:.1f} s, {d.packet_count} paquetes")
        mark = (f'<circle class="{css}" cx="{a:.1f}" cy="{y}" r="4"/>' if b - a < 8 else
                f'<rect class="bar {css}" x="{a:.1f}" y="{y - 5}" width="{b - a:.1f}" height="10" rx="4"/>')
        out.append(f'<g class="mark"><title>{esc(tip)}</title>'
                   f'<rect class="hit" x="0" y="{i * ROW_H}" width="{WIDTH}" height="{ROW_H}"/>'
                   f'<text class="secondary" x="{LABEL_W - 8}" y="{y + 4}" text-anchor="end">'
                   f'{esc(_name(d)[:38])}</text>{mark}</g>')
    out.append("</svg>")
    return "".join(out)


def timeline_section(devices):
    timed = [d for d in devices.values() if d.first_seen is not None]
    if not timed:
        return '<p class="note">Este análisis no tiene horas de paquetes (informe antiguo).</p>'
    t0 = min(d.first_seen for d in timed)
    t1 = max(d.last_seen or d.first_seen for d in timed)
    start = datetime.fromtimestamp(t0).strftime("%d/%m/%Y %H:%M:%S")
    by_type = {}
    for d in timed:
        if d.labels:
            by_type.setdefault(_type(d), []).append(d)
    rows = []
    for label in sorted(by_type, key=lambda t: (-len(by_type[t]), t)):
        rows.append(("cabecera", f"{label} ({len(by_type[label])})"))
        rows += [("dispositivo", d) for d in sorted(by_type[label], key=lambda d: d.first_seen)]
    duration = _rel(t1 - t0, t1 - t0).lstrip("+")
    parts = [f'<p class="note">Inicio de la captura: {esc(start)} · duración {esc(duration)}</p>']
    if rows:
        parts.append(timeline_svg(rows, t0, t1, "Línea de tiempo de los dispositivos identificados"))
    unknown = sorted((d for d in timed if not d.labels), key=lambda d: d.first_seen)
    if unknown:
        parts.append(f"<details><summary>{UNKNOWN} ({len(unknown)})</summary>"
                     + timeline_svg([("dispositivo", d) for d in unknown], t0, t1,
                                    "Línea de tiempo: sin identificar") + "</details>")
    return "".join(parts)


def data_table(devices, risk):
    level = {r["mac"]: r["level"] for r in risk}
    rows = []
    for d in sorted(devices.values(), key=lambda d: (_type(d) == UNKNOWN, _type(d), _name(d))):
        best = d.labels[0] if d.labels else {}
        rows.append("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in (
            _type(d), best.get("confidence", "-"), level.get(d.mac, "-"), _name(d), d.ip or "-", d.mac,
            d.vendor, iso_time(d.first_seen) or "-", iso_time(d.last_seen) or "-"))
            + f"<td class='num'>{d.packet_count}</td></tr>")
    head = "".join(f"<th>{h}</th>" for h in ("Tipo", "Confianza", "Riesgo", "Nombre", "IP", "MAC",
                                             "Fabricante", "Primer paquete", "Último paquete", "Paquetes"))
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"


def build_html(devices, summary):
    risk = summary.get("risk") or build_risk(devices)
    alerts = summary.get("alerts", [])
    identified = sum(1 for d in devices.values() if d.labels)
    mode = summary.get("mode", "-")
    source = summary.get("pcap") or summary.get("network") or ""
    source = re.split(r"[\\/]", source)[-1]          # sin la ruta (lleva el usuario del equipo)
    anon = " · anonimizado" if summary.get("anonymized") else ""
    tiles = "".join(f'<div class="tile"><b>{v}</b><span>{esc(k)}</span></div>' for k, v in (
        ("dispositivos", len(devices)), ("identificados", identified),
        ("con riesgo", len(risk)), ("alertas", len(alerts)), ("CVE", len(summary.get("cves", [])))))
    present = {r["level"] for r in risk}               # leyenda solo de los niveles que aparecen
    legend_status = "".join(f'<span><span class="sw" style="background:var(--{css})"></span>{icon} {esc(name)}</span>'
                            for name, (css, icon) in RISK_STYLE.items() if name in present)
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Informe visual IoT</title>
<style>{STYLE}</style></head>
<body><div class="viz-root"><main>
<h1>Informe visual del escáner IoT</h1>
<p class="sub">Generado {esc(summary.get("generated_at", ""))} · modo {esc(mode)} {esc(source)}{esc(anon)}</p>
<div class="tiles">{tiles}</div>
<section class="card"><h2>Dispositivos por tipo probable</h2>
<p class="note">La identificación es heurística: una hipótesis para el analista. Pasa el ratón por una
barra para ver el detalle.</p>{types_chart(devices)}</section>
<div class="two">
<section class="card"><h2>Riesgo por dispositivo</h2>
<p class="note">Resume alertas y CVE fiables; los CVE por fabricante no cuentan.</p>
{risk_chart(risk, len(devices))}{f'<div class="legend">{legend_status}</div>' if legend_status else ""}</section>
<section class="card"><h2>Alertas por severidad</h2>
<p class="note">Hechos observados en el tráfico (puertos, UPnP IGD, EUI-64…).</p>
{alerts_chart(alerts)}</section>
</div>
<section class="card"><h2>Línea de tiempo</h2>
<p class="note">De su primer a su último paquete en la captura; un punto = se vio en un solo instante.
Sirve para reconocer cada aparato al encenderlo o desenchufarlo.</p>
{timeline_section(devices)}</section>
<section class="card"><h2>Datos</h2>
<details><summary>Tabla con todos los dispositivos</summary>{data_table(devices, risk)}</details></section>
</main></div></body></html>
"""


def write_html(devices, summary, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(build_html(devices, summary))
    log.info("Informe visual guardado en %s", path)
