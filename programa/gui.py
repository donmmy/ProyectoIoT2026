#!/usr/bin/env python3
"""
gui.py — Interfaz gráfica (tkinter) del escáner de dispositivos IoT.

Hace lo mismo que net_device_scanner.py pero sin comandos: elegir modo,
interfaz y tiempos, lanzar el análisis y ver dispositivos, alertas y resumen.
Exporta a JSON/CSV con los mismos módulos que la CLI.

USO LEGAL: solo en redes propias o con autorización explícita.

    python gui.py          (la captura en vivo necesita administrador/root)
"""

import ctypes
import os
import queue
import tempfile
import sys
import threading
import time
import webbrowser
from pathlib import Path
import logging
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from scapy.all import conf
except ImportError:
    # Con pythonw no hay consola: el aviso tiene que salir en una ventana
    msg = "Falta scapy. Instálalo con: pip install -r requirements.txt"
    print(f"[!] {msg}")
    try:
        _r = tk.Tk()
        _r.withdraw()
        messagebox.showerror("Escáner IoT", msg)
    except tk.TclError:
        pass
    sys.exit(1)

import net_device_scanner as cli
from iot_scanner import report, visual
from iot_scanner.logsetup import ConsoleFormatter, setup_logging

MODES = {
    "arp+sniff": "ARP scan + escucha pasiva",
    "sniff-only": "Solo escucha pasiva",
    "arp-only": "Solo ARP scan",
    "pcap": "Analizar un fichero .pcap",
}
AUTO_IFACE = "(automática)"
EXAMPLES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "ejemplos")
SEVERITY_COLORS = {"ALTA": "#f8d7da", "MEDIA": "#fff3cd", "BAJA": "#e2e3e5"}


# ----------------------------------------------------------------------
# Lógica sin interfaz (testeable)
# ----------------------------------------------------------------------

def is_admin():
    try:
        if os.name == "nt":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def npcap_ok():
    """En Windows Scapy necesita Npcap para capturar; en Linux/Mac no aplica."""
    return os.name != "nt" or bool(getattr(conf, "use_pcap", False))


def list_interfaces():
    """[(etiqueta visible, nombre para scapy)] con las interfaces que tienen IP."""
    items = []
    try:
        for i in conf.ifaces.values():
            ip = getattr(i, "ip", "") or ""
            if not ip or ip.startswith("127.") or ip.startswith("169.254."):
                continue
            items.append((f"{i.name} — {i.description} ({ip})", i.name))
    except Exception:  # sin Npcap o sin permisos: solo queda la opción automática
        return items
    return items


def build_argv(mode, iface=None, network=None, seconds=30, arp_timeout=3, pcap=None, cve=False,
               save_pcap=None, raw_packets=False):
    """Traduce las opciones de la ventana a argumentos de la CLI."""
    argv = ["-t", str(int(seconds)), "--arp-timeout", str(int(arp_timeout))]
    if cve:
        argv.append("--cve")
    if mode == "pcap":
        if not pcap:
            raise ValueError("Elige un fichero .pcap")
        return argv + ["--pcap", pcap]
    if iface:
        argv += ["-i", iface]
    if network:
        argv += ["-n", network]
    if mode == "sniff-only":
        argv.append("--sniff-only")
    elif mode == "arp-only":
        argv.append("--no-sniff")
    if save_pcap and mode != "arp-only":     # solo hay paquetes que guardar si se escucha
        argv += ["--save-pcap", save_pcap]
    if raw_packets and mode != "arp-only":   # solo hay paquetes que mostrar si se escucha
        argv.append("--raw-packets")
    return argv


def run_analysis(argv, stop_event=None):
    """Ejecuta el mismo flujo que la CLI y devuelve (devices, summary).

    `stop_event` permite cortar la escucha en vivo antes de tiempo (botón Detener)."""
    args = cli.parse_args(argv)
    devices, meta = cli.analyze(args, stop_event)
    return devices, report.build_summary(devices, meta)


def _hhmmss(iso):
    """'2026-11-19T18:30:04+01:00' -> '18:30:04' (para el detalle de la GUI)."""
    return iso[11:19] if iso else "-"


UNKNOWN_GROUP = "Sin identificar"
UNKNOWN_VENDORS = ("desconocido", "MAC aleatoria")


def row_name(dev, ip):
    """Texto de la fila en la columna de la carpeta: hostname; si no, fabricante; si tampoco, la IP.

    Sin hostname, repetir la IP (que ya tiene su columna) no aporta: el fabricante identifica mejor.
    """
    if dev.hostname:
        return dev.hostname
    if dev.vendor and dev.vendor not in UNKNOWN_VENDORS:
        return dev.vendor
    return ip


def _group_key(label, members, risk_by_mac):
    """Orden de las carpetas: la de peor riesgo primero, luego la más grande; Sin identificar al final."""
    worst = min((report.RISK_ORDER.get(risk_by_mac.get(d.mac), 9) for d in members), default=9)
    return (label == UNKNOWN_GROUP, worst, -len(members), label)


SUMMARY_META_KEYS = ("mode", "pcap", "iface", "network", "listen_seconds", "cve_search", "saved_pcap",
                     "packets")


class _QueueLogHandler(logging.Handler):
    """Lleva los mensajes de logging del análisis a la pestaña Registro."""

    def __init__(self, q):
        super().__init__()
        self.q = q
        self.setFormatter(ConsoleFormatter())

    def emit(self, record):
        try:
            self.q.put(("log", self.format(record) + "\n"))
        except Exception:  # un fallo al registrar no debe tumbar el análisis
            self.handleError(record)


# ----------------------------------------------------------------------
# Ventana
# ----------------------------------------------------------------------

class ScannerApp(ttk.Frame):
    def __init__(self, master):
        super().__init__(master, padding=10)
        self.master = master
        self._temp_files = []   # HTML temporales de "Ver gráficas": se borran al cerrar
        master.protocol("WM_DELETE_WINDOW", self._on_close)
        self.queue = queue.Queue()
        self.devices = {}
        self.summary = None
        self.worker = None
        self.stop_event = threading.Event()
        self.started_at = 0
        self.expected = 0
        self.anonymize = tk.BooleanVar(value=False)
        self.cve = tk.BooleanVar(value=False)
        self.save_pcap = tk.BooleanVar(value=False)
        self.raw_packets = tk.BooleanVar(value=False)
        self.filter_text = tk.StringVar()
        self._all_rows = []   # (mac, carpeta) de cada fila, para el filtro
        self._groups = {}     # carpeta -> {"label", "total"}
        self._group_order = []
        setup_logging(extra_handler=_QueueLogHandler(self.queue))

        master.title("Escáner de dispositivos IoT")
        # Lo más alto que quepa (la tabla necesita sitio): hasta 900 px, sin pasarse de la pantalla
        height = max(560, min(900, master.winfo_screenheight() - 100))
        master.geometry(f"1150x{height}")
        master.minsize(900, 560)
        self.pack(fill="both", expand=True)

        self._build_config()
        self._build_results()
        self._build_footer()
        self._on_mode_change()
        self.after(100, self._poll_queue)

    # ---------------- construcción ----------------

    def _build_config(self):
        box = ttk.LabelFrame(self, text="Configuración", padding=8)
        box.pack(fill="x")

        self.mode = tk.StringVar(value="arp+sniff")
        modes = ttk.Frame(box)
        modes.grid(row=0, column=0, columnspan=6, sticky="w", pady=(0, 6))
        for key, text in MODES.items():
            ttk.Radiobutton(modes, text=text, value=key, variable=self.mode,
                            command=self._on_mode_change).pack(side="left", padx=(0, 14))

        ttk.Label(box, text="Interfaz:").grid(row=1, column=0, sticky="w")
        self.ifaces = list_interfaces()
        self.iface = ttk.Combobox(box, state="readonly", width=60,
                                  values=[AUTO_IFACE] + [label for label, _ in self.ifaces])
        self.iface.current(0)
        self.iface.grid(row=1, column=1, columnspan=3, sticky="we", padx=4)

        ttk.Label(box, text="Red (CIDR):").grid(row=1, column=4, sticky="e")
        self.network = ttk.Entry(box, width=20)
        self.network.grid(row=1, column=5, sticky="w", padx=4)
        ttk.Label(box, text="vacío = autodetectar", foreground="gray").grid(row=2, column=5, sticky="w", padx=4)

        ttk.Label(box, text="Escucha (s):").grid(row=2, column=0, sticky="w", pady=4)
        self.seconds = tk.IntVar(value=30)
        self.seconds_box = ttk.Spinbox(box, from_=5, to=3600, increment=5, width=8, textvariable=self.seconds)
        self.seconds_box.grid(row=2, column=1, sticky="w", padx=4)

        ttk.Label(box, text="Timeout ARP (s):").grid(row=2, column=2, sticky="e")
        self.arp_timeout = tk.IntVar(value=3)
        self.arp_box = ttk.Spinbox(box, from_=1, to=30, width=6, textvariable=self.arp_timeout)
        self.arp_box.grid(row=2, column=3, sticky="w", padx=4)

        ttk.Label(box, text="Fichero .pcap:").grid(row=3, column=0, sticky="w")
        self.pcap = ttk.Entry(box)
        self.pcap.grid(row=3, column=1, columnspan=3, sticky="we", padx=4)
        self.pcap_btn = ttk.Button(box, text="Examinar…", command=self._choose_pcap)
        self.pcap_btn.grid(row=3, column=4, sticky="w")

        self.start_btn = ttk.Button(box, text="▶ Iniciar análisis", command=self._start)
        self.start_btn.grid(row=3, column=5, sticky="e", padx=4)
        self.stop_btn = ttk.Button(box, text="■ Detener", command=self._stop, state="disabled")
        self.stop_btn.grid(row=3, column=6, sticky="e", padx=4)
        box.columnconfigure(3, weight=1)

        ttk.Checkbutton(box, text="Buscar CVE conocidos (NVD + CISA KEV; necesita internet, solo envía modelos)",
                        variable=self.cve).grid(row=5, column=0, columnspan=7, sticky="w", pady=(4, 0))
        self.save_pcap_box = ttk.Checkbutton(
            box, text="Guardar la captura en un .pcap (para Wireshark o repetir el análisis; lleva datos sensibles)",
            variable=self.save_pcap)
        self.save_pcap_box.grid(row=6, column=0, columnspan=7, sticky="w")
        self.raw_packets_box = ttk.Checkbutton(
            box, text="Mostrar cada paquete en bruto en el Registro (diagnóstico; puede llenar mucho)",
            variable=self.raw_packets)
        self.raw_packets_box.grid(row=7, column=0, columnspan=7, sticky="w")

        self.admin_note = ttk.Label(box, foreground="#a15c00")
        self.admin_note.grid(row=4, column=0, columnspan=7, sticky="w", pady=(4, 0))

    def _build_results(self):
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, pady=8)

        # Dispositivos: tabla + detalle
        dev_tab = ttk.Frame(self.tabs)
        self.tabs.add(dev_tab, text="Dispositivos")
        pane = ttk.PanedWindow(dev_tab, orient="vertical")
        pane.pack(fill="both", expand=True)

        cols = ("ip", "mac", "vendor", "hostname", "conf", "riesgo", "pkts", "alertas", "cves")
        heads = ("IP", "MAC", "Fabricante", "Hostname", "Confianza", "Riesgo", "Paquetes", "Alertas", "CVE")
        widths = (110, 130, 150, 140, 80, 70, 70, 60, 50)
        table_frame = ttk.Frame(pane)
        bar = ttk.Frame(table_frame)
        bar.pack(fill="x", pady=(0, 4))
        ttk.Label(bar, text="Filtrar:").pack(side="left")
        self.filter_entry = ttk.Entry(bar, textvariable=self.filter_text, width=40)
        self.filter_entry.pack(side="left", padx=4)
        self.filter_info = ttk.Label(bar, foreground="#555")
        self.filter_info.pack(side="left", padx=6)
        self.filter_text.trace_add("write", lambda *_: self._apply_filter())
        ttk.Button(bar, text="Contraer todo", command=lambda: self._open_groups(False)).pack(side="right")
        ttk.Button(bar, text="Expandir todo", command=lambda: self._open_groups(True)).pack(side="right", padx=4)
        # Una "carpeta" por tipo probable; "Sin identificar" empieza cerrada y va al final
        self.tree = self._make_tree(table_frame, cols, heads, widths, tree_column="Tipo / equipo")
        self.tree.tag_configure("grupo", font=("TkDefaultFont", 9, "bold"))
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        pane.add(table_frame, weight=5)

        self.detail = tk.Text(pane, height=7, wrap="word", font=("Consolas", 9), state="disabled")
        pane.add(self.detail, weight=2)

        # Alertas
        alert_tab = ttk.Frame(self.tabs)
        self.tabs.add(alert_tab, text="Alertas")
        self.alerts = self._make_tree(alert_tab, ("sev", "dev", "mac", "port", "msg"),
                                      ("Severidad", "Dispositivo", "MAC", "Puerto", "Motivo"),
                                      (80, 130, 140, 60, 600))
        for sev, color in SEVERITY_COLORS.items():
            self.alerts.tag_configure(sev, background=color)

        # CVE: aparte de las alertas (hipótesis sobre el modelo, no un hecho observado)
        cve_tab = ttk.Frame(self.tabs)
        self.tabs.add(cve_tab, text="CVE")
        cve_pane = ttk.PanedWindow(cve_tab, orient="vertical")
        cve_pane.pack(fill="both", expand=True)
        cve_frame = ttk.Frame(cve_pane)
        self.cve_tree = self._make_tree(
            cve_frame, ("id", "cvss", "kev", "cert", "dev", "prod", "desc"),
            ("CVE", "CVSS", "KEV", "Certeza", "Dispositivo", "Producto", "Descripción"),
            (130, 50, 45, 110, 120, 150, 500))
        self.cve_tree.tag_configure("kev", background=SEVERITY_COLORS["ALTA"])
        self.cve_tree.tag_configure("guess", foreground="#777")   # nivel fabricante: suposición
        self.cve_tree.bind("<<TreeviewSelect>>", self._on_cve_select)
        cve_pane.add(cve_frame, weight=3)
        # Una celda de Treeview no ajusta el texto: la descripción entera va aquí debajo
        self.cve_detail = tk.Text(cve_pane, height=6, wrap="word", font=("Consolas", 9), state="disabled")
        cve_pane.add(self.cve_detail, weight=2)
        self._cves = {}

        # Resumen y registro
        self.summary_text = self._make_text_tab("Resumen")
        self.log = self._make_text_tab("Registro")

    def _make_tree(self, parent, cols, heads, widths, tree_column=None):
        tree = ttk.Treeview(parent, columns=cols, show="tree headings" if tree_column else "headings",
                            selectmode="browse", height=15 if tree_column else 10)
        if tree_column:
            tree.heading("#0", text=tree_column)
            tree.column("#0", width=210, anchor="w")
        for c, h, w in zip(cols, heads, widths):
            tree.heading(c, text=h, command=lambda c=c, t=tree: self._sort_tree(t, c, False))
            tree.column(c, width=w, anchor="w")
        sb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return tree

    def _make_text_tab(self, title):
        frame = ttk.Frame(self.tabs)
        self.tabs.add(frame, text=title)
        text = tk.Text(frame, wrap="word", font=("Consolas", 9), state="disabled")
        sb = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=sb.set)
        text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return text

    def _build_footer(self):
        foot = ttk.Frame(self)
        foot.pack(fill="x")
        self.progress = ttk.Progressbar(foot, mode="determinate", length=260)
        self.progress.pack(side="left")
        self.status = ttk.Label(foot, text="Listo.")
        self.status.pack(side="left", padx=8)
        self.charts_btn = ttk.Button(foot, text="Ver gráficas", command=self._show_charts, state="disabled")
        self.charts_btn.pack(side="right", padx=(6, 0))
        self.csv_btn = ttk.Button(foot, text="Exportar CSV…", command=self._export_csv, state="disabled")
        self.csv_btn.pack(side="right")
        self.json_btn = ttk.Button(foot, text="Exportar JSON…", command=self._export_json, state="disabled")
        self.json_btn.pack(side="right", padx=6)
        ttk.Checkbutton(foot, text="Anonimizar al exportar (MAC, IP, hostname)",
                        variable=self.anonymize).pack(side="right", padx=6)

    # ---------------- eventos ----------------

    def _on_mode_change(self):
        mode = self.mode.get()
        live = mode != "pcap"
        for w in (self.iface, self.network, self.arp_box):
            w.configure(state=("readonly" if w is self.iface else "normal") if live else "disabled")
        self.seconds_box.configure(state="normal" if mode in ("arp+sniff", "sniff-only") else "disabled")
        if mode == "arp-only":
            self.arp_box.configure(state="normal")
        if mode == "sniff-only":
            self.arp_box.configure(state="disabled")
        self.pcap.configure(state="disabled" if live else "normal")
        self.pcap_btn.configure(state="disabled" if live else "normal")
        # Solo se puede guardar/mostrar lo que se escucha en vivo
        live_listen = "normal" if mode in ("arp+sniff", "sniff-only") else "disabled"
        self.save_pcap_box.configure(state=live_listen)
        self.raw_packets_box.configure(state=live_listen)

        if live and not npcap_ok():
            self.admin_note.configure(text="⚠ No se detecta Npcap: instálalo desde https://npcap.com para "
                                           "capturar en vivo. El modo .pcap funciona sin él.")
        elif live and not is_admin():
            self.admin_note.configure(text="⚠ La captura en vivo necesita ejecutar como administrador. "
                                           "El modo .pcap funciona sin permisos.")
        else:
            self.admin_note.configure(text="")

    def _choose_pcap(self):
        initial = os.path.normpath(EXAMPLES_DIR) if os.path.isdir(EXAMPLES_DIR) else None
        path = filedialog.askopenfilename(title="Elegir captura", initialdir=initial,
                                          filetypes=[("Capturas", "*.pcap *.pcapng"), ("Todos", "*.*")])
        if path:
            self.pcap.delete(0, "end")
            self.pcap.insert(0, path)

    def _selected_iface(self):
        idx = self.iface.current()
        return self.ifaces[idx - 1][1] if idx > 0 else None

    def _start(self):
        if self.worker and self.worker.is_alive():
            return
        mode = self.mode.get()
        try:
            save_path = None
            if self.save_pcap.get() and mode in ("arp+sniff", "sniff-only"):
                save_path = filedialog.asksaveasfilename(
                    title="Guardar captura", defaultextension=".pcap", initialfile="captura.pcap",
                    filetypes=[("Captura pcap", "*.pcap")])
                if not save_path:      # cancelado: no se empieza
                    return
            argv = build_argv(mode, self._selected_iface(), self.network.get().strip() or None,
                              self.seconds.get(), self.arp_timeout.get(), self.pcap.get().strip() or None,
                              cve=self.cve.get(), save_pcap=save_path, raw_packets=self.raw_packets.get())
        except (ValueError, tk.TclError) as e:
            messagebox.showerror("Opciones no válidas", str(e) or "Revisa los números introducidos.")
            return
        if mode != "pcap" and not messagebox.askokcancel(
                "Uso legal", "Vas a escanear/escuchar la red.\n\n"
                             "Hazlo solo en redes propias o con autorización explícita.\n¿Continuar?"):
            return

        self._clear_results()
        self.start_btn.configure(state="disabled")
        self.json_btn.configure(state="disabled")
        self.csv_btn.configure(state="disabled")
        self.charts_btn.configure(state="disabled")
        self.status.configure(text="Analizando…")
        self.tabs.select(4)  # Registro
        self.started_at = time.time()
        self.expected = 0 if mode == "pcap" else (
            self.arp_timeout.get() + (0 if mode == "arp-only" else self.seconds.get()))
        if self.expected:
            self.progress.configure(mode="determinate", maximum=self.expected, value=0)
        else:
            self.progress.configure(mode="indeterminate")
            self.progress.start(12)

        self.stop_event = threading.Event()
        if mode in ("arp+sniff", "sniff-only"):
            self.stop_btn.configure(state="normal")
        self.worker = threading.Thread(target=self._work, args=(argv, self.stop_event), daemon=True)
        self.worker.start()

    def _stop(self):
        """Corta la escucha en vivo; se analiza lo capturado hasta ahora."""
        self.stop_event.set()
        self.stop_btn.configure(state="disabled")
        self.status.configure(text="Deteniendo la escucha…")

    def _work(self, argv, stop_event):
        try:
            self.queue.put(("done", run_analysis(argv, stop_event)))
        except PermissionError:
            self.queue.put(("error", "Necesitas permisos de administrador para capturar paquetes."))
        except SystemExit:
            self.queue.put(("error", "Opciones no válidas (revisa tiempos y red)."))
        except Exception as e:
            self.queue.put(("error", f"{type(e).__name__}: {e}"))

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "log":
                    self._append(self.log, payload)
                elif kind == "done":
                    self._finish(*payload)
                elif kind == "error":
                    self._fail(payload)
        except queue.Empty:
            pass
        if self.worker and self.worker.is_alive() and self.expected and not self.stop_event.is_set():
            elapsed = time.time() - self.started_at
            self.progress.configure(value=min(elapsed, self.expected))
            self.status.configure(text=f"Analizando… {int(elapsed)}/{self.expected} s")
        self.after(100, self._poll_queue)

    def _stop_progress(self):
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def _fail(self, msg):
        self._stop_progress()
        self.status.configure(text="Error.")
        self._append(self.log, f"[!] {msg}\n")
        messagebox.showerror("Error en el análisis", msg)

    def _finish(self, devices, summary):
        self._stop_progress()
        self.devices, self.summary = devices, summary
        self.show_results(devices, summary)
        self.json_btn.configure(state="normal")
        self.csv_btn.configure(state="normal")
        self.charts_btn.configure(state="normal")
        self.status.configure(text=f"{summary['device_count']} dispositivos, "
                                   f"{len(summary['alerts'])} alertas.")
        self.tabs.select(0)

    # ---------------- resultados ----------------

    def _clear_results(self):
        for t in (self.tree, self.alerts, self.cve_tree):
            t.delete(*t.get_children())
        for t in (self.detail, self.cve_detail, self.summary_text, self.log):
            self._set_text(t, "")
        self._cves = {}

    def show_results(self, devices, summary):
        risk_by_mac = {r["mac"]: r["level"] for r in summary.get("risk", [])}
        alerts_by_mac = {}
        for a in summary["alerts"]:
            alerts_by_mac[a["mac"]] = alerts_by_mac.get(a["mac"], 0) + 1

        self.tree.delete(*self.tree.get_children())
        self._all_rows, self._groups = [], {}
        members = {}
        for d in devices.values():
            members.setdefault(d.labels[0]["label"] if d.labels else UNKNOWN_GROUP, []).append(d)
        self._group_order = []
        for label in sorted(members, key=lambda g: _group_key(g, members[g], risk_by_mac)):
            gid = f"grupo:{label}"
            self.tree.insert("", "end", iid=gid, text=label, open=label != UNKNOWN_GROUP, tags=("grupo",))
            self._groups[gid] = {"label": label, "total": len(members[label])}
            self._group_order.append(gid)
            for d in sorted(members[label], key=report._sort_key):
                best = d.labels[0] if d.labels else {}
                # Dispositivos solo IPv6 (Matter/Thread): se muestra su primera IPv6
                ip = d.ip or (sorted(d.ipv6)[0] if d.ipv6 else "-")
                # En la columna de la carpeta, el nombre del equipo (si no, parece una fila vacía)
                self.tree.insert(gid, "end", iid=d.mac, text=row_name(d, ip), values=(
                    ip, d.mac, d.vendor, d.hostname or "-", best.get("confidence", "-"),
                    risk_by_mac.get(d.mac, "-"), d.packet_count, alerts_by_mac.get(d.mac, 0) or "",
                    len(d.cves) or ""))
                self._all_rows.append((d.mac, gid))
        self._apply_filter()

        self.alerts.delete(*self.alerts.get_children())
        for a in summary["alerts"]:
            self.alerts.insert("", "end", tags=(a["severity"],),
                               values=(a["severity"], a["device"], a["mac"],
                                       "-" if a["port"] is None else a["port"], a["message"]))
        self.tabs.tab(1, text=f"Alertas ({len(summary['alerts'])})")

        self.cve_tree.delete(*self.cve_tree.get_children())
        self._cves = {}
        for c in summary.get("cves", []):
            tags = ("kev",) if c["kev"] else ("guess",) if c["certainty"] == "fabricante" else ()
            iid = self.cve_tree.insert("", "end", tags=tags, values=(
                c["id"], "-" if c["cvss"] is None else c["cvss"], "sí" if c["kev"] else "",
                report.certainty_label(c["certainty"]), c["device"], c["product"], c["summary"]))
            self._cves[iid] = c
        self._set_text(self.cve_detail, "Selecciona un CVE para ver su descripción completa."
                       if self._cves else "")
        searched = "cve_search" in summary
        self.tabs.tab(2, text=f"CVE ({len(summary.get('cves', []))})" if searched else "CVE (no buscados)")

        self._set_text(self.summary_text, self._summary_text(summary))

    @staticmethod
    def _summary_text(s):
        lines = [f"Generado: {s.get('generated_at', '')}",
                 f"Modo: {s.get('mode', '-')}" + (f"   Interfaz: {s['iface']}" if s.get("iface") else "")
                 + (f"   Red: {s['network']}" if s.get("network") else ""),
                 "",
                 f"Dispositivos: {s['device_count']}  (identificados: {s['identified_count']})",
                 "", "Protocolos más comunes:"]
        lines += [f"   {p:<12} {n}" for p, n in s["top_protocols"]] or ["   (ninguno)"]
        packets = s.get("packets")
        if packets:
            # Diagnóstico: si no llega un protocolo, los tipos que dependen de él no pueden salir
            lines += ["", f"Paquetes recibidos: {packets['total']}. De descubrimiento (de otros equipos):"]
            lines += [f"   {p:<12} {n}" for p, n in packets["by_protocol"].items()]
            lines += [f"   [!] {h}" for h in report.packet_hints(packets)]
        lines += ["", "Tipos de dispositivo:"]
        lines += [f"   {t:<45} {n}" for t, n in s["device_types"]] or ["   (ninguno)"]
        lines += ["", f"Alertas: {len(s['alerts'])}"]
        for sev in ("ALTA", "MEDIA", "BAJA"):
            n = sum(1 for a in s["alerts"] if a["severity"] == sev)
            if n:
                lines.append(f"   {sev:<6} {n}")
        stats = s.get("cve_search")
        if stats:
            lines += ["", f"CVE conocidos: {len(s.get('cves', []))} ({stats['kev']} en CISA KEV)",
                      f"   por modelo: {stats['searched']} dispositivos; solo por fabricante: {stats['by_vendor']}"
                      " (suposición: CVE recientes de su hardware)",
                      f"   por librería de un banner (miniupnpd, BusyBox…): {stats.get('by_software', 0)}",
                      f"   sin datos para buscar: {stats['not_searched']}",
                      f"   {stats['discarded_by_version']} descartados porque la versión anunciada no es vulnerable"]
            if stats.get("errors"):
                lines.append(f"   [!] {stats['errors']} consultas fallaron: resultado incompleto")
        else:
            lines += ["", "CVE conocidos: no buscados (marca «Buscar CVE conocidos»)"]
        lines += ["", "La identificación es heurística: es una hipótesis para el analista, no un veredicto."]
        return "\n".join(lines)

    def _on_cve_select(self, _event=None):
        sel = self.cve_tree.selection()
        c = self._cves.get(sel[0]) if sel else None
        if not c:
            return
        cvss = "-" if c["cvss"] is None else c["cvss"]
        lines = [f"{c['id']}  ·  CVSS {cvss}  ·  {report.certainty_label(c['certainty'])}"
                 + ("  ·  en CISA KEV (explotado activamente)" if c["kev"] else ""),
                 f"Dispositivo: {c['device']}    Producto: {c['product']}", "", c["summary"] or "(sin descripción)",
                 "", f"https://nvd.nist.gov/vuln/detail/{c['id']}"]
        self._set_text(self.cve_detail, "\n".join(lines))

    def _on_select(self, _event=None):
        sel = self.tree.selection()
        if sel and sel[0] in self._groups:          # una carpeta: resumen del grupo
            g = self._groups[sel[0]]
            shown = len(self.tree.get_children(sel[0]))
            self._set_text(self.detail, f"{g['label']}: {g['total']} dispositivos"
                           + (f" ({shown} con el filtro actual)" if shown != g["total"] else "")
                           + ".\nAbre la carpeta y elige uno para ver su detalle.")
            return
        dev = self.devices.get(sel[0]) if sel else None
        if not dev:
            return
        d = dev.to_dict()
        lines = [f"{d['ip'] or '-'}   {d['mac']}   {d['vendor']}   hostname: {d['hostname'] or '-'}",
                 f"origen: {d['source']}   paquetes: {d['packet_count']}   "
                 f"visto: {_hhmmss(d['first_seen'])} → {_hhmmss(d['last_seen'])}", ""]
        if dev.labels:
            lines.append("Etiquetas candidatas:")
            for lab in dev.labels:
                lines.append(f"  • {lab['label']}  — confianza {lab['confidence']} (puntos {lab['score']})")
                lines += [f"      - {e}" for e in lab["evidence"]]
        else:
            lines.append("Sin etiquetas: no casa con ninguna regla.")
        lines.append("")
        for key, title in (("protocols", "Protocolos"), ("ports_src", "Puertos que sirve"),
                           ("ports_dst", "Puertos a los que conecta"), ("mdns_services", "Servicios mDNS"),
                           ("mdns_queries", "Busca por mDNS"),
                           ("dns_queries", "Consultas DNS"), ("tls_sni", "TLS (SNI)"),
                           ("ntp_servers", "Servidores NTP"), ("ipv6", "IPv6"),
                           ("wsd_types", "WS-Discovery"), ("models", "Modelo"),
                           ("firmware", "Firmware"), ("mdns_txt", "TXT de mDNS"),
                           ("upnp_types", "Tipos UPnP (SSDP)"), ("software", "Librerías con versión"),
                           ("dhcp_fingerprint", "Huella DHCP (opción 55)"), ("ja3", "Huella TLS (JA3)"),
                           ("banners", "Banners")):
            values = d.get(key)
            if values:
                lines.append(f"{title}: {', '.join(map(str, values))}")
        if dev.cves:
            lines.append("CVE conocidos:")
            lines += [f"  • {c['id']}  CVSS {c['cvss']}  certeza {report.certainty_label(c['certainty'])}"
                      f"{'  [KEV: explotado activamente]' if c['kev'] else ''}\n      {c['summary']}"
                      for c in dev.cves]
        self._set_text(self.detail, "\n".join(lines))

    def _sort_tree(self, tree, col, reverse):
        def key(item):
            v = item[0]
            if v in report.RISK_ORDER:        # ALTO, MEDIO, BAJO por gravedad, no por orden alfabético
                return (0, report.RISK_ORDER[v])
            return (0, int(v)) if str(v).isdigit() else (1, str(v).lower())
        # En la tabla de dispositivos se ordena dentro de cada carpeta; las carpetas no se mueven
        parents = self._group_order if tree is self.tree else [""]
        for parent in parents:
            rows = [(tree.set(k, col), k) for k in tree.get_children(parent)]
            rows.sort(key=key, reverse=reverse)
            for i, (_, k) in enumerate(rows):
                tree.move(k, parent, i)
        tree.heading(col, command=lambda: self._sort_tree(tree, col, not reverse))

    def _open_groups(self, open_):
        for gid in self._group_order:
            self.tree.item(gid, open=open_)

    def device_rows(self):
        """Dispositivos visibles en la tabla, dentro de sus carpetas."""
        return [k for gid in self.tree.get_children("") for k in self.tree.get_children(gid)]

    # ---------------- filtro ----------------

    def _apply_filter(self):
        """Muestra solo las filas que contienen el texto (IP, MAC, fabricante, hostname, tipo...)."""
        needle = self.filter_text.get().strip().lower()
        shown = {gid: 0 for gid in self._group_order}
        for mac, gid in self._all_rows:
            values = " ".join(str(v) for v in self.tree.item(mac, "values")).lower()
            if not needle or needle in values or needle in self._groups[gid]["label"].lower():
                self.tree.reattach(mac, gid, "end")
                shown[gid] += 1
            else:
                self.tree.detach(mac)
        for i, gid in enumerate(self._group_order):
            g, n = self._groups[gid], shown[gid]
            if needle and not n:
                self.tree.detach(gid)               # carpeta sin coincidencias: fuera
                continue
            self.tree.reattach(gid, "", i)
            count = f"{n} de {g['total']}" if needle else str(g["total"])
            # Al filtrar se abren las carpetas con resultados; sin filtro, como al principio
            self.tree.item(gid, text=f"{g['label']}  ({count})",
                           open=True if needle else g["label"] != UNKNOWN_GROUP)
        total = len(self._all_rows)
        self.filter_info.configure(text=f"{sum(shown.values())} de {total}" if needle else "")

    # ---------------- exportar ----------------

    def _show_charts(self, open_browser=True):
        """Informe visual en un HTML temporal abierto en el navegador (se borra al cerrar la ventana).

        Respeta la casilla Anonimizar. El fichero va a la carpeta temporal del usuario: no se
        borra al momento porque el navegador lo abre por su cuenta, un poco después."""
        devices, summary = self._report_data()
        fd, path = tempfile.mkstemp(prefix="iot_scanner_", suffix=".html")
        os.close(fd)
        visual.write_html(devices, summary, path)
        self._temp_files.append(path)
        if open_browser:
            webbrowser.open(Path(path).as_uri())
        self.status.configure(text="Gráficas abiertas en el navegador.")
        return path

    def _on_close(self):
        for path in self._temp_files:
            try:
                os.remove(path)
            except OSError:
                pass            # ya borrado, o el navegador aún lo tiene abierto
        self._temp_files.clear()
        self.master.destroy()

    def _report_data(self):
        """(devices, summary) a exportar: los reales o una copia con seudónimos."""
        if not self.anonymize.get():
            return self.devices, self.summary
        meta = {k: self.summary[k] for k in SUMMARY_META_KEYS if k in self.summary}
        devices, meta = report.anonymize(self.devices, meta)
        return devices, report.build_summary(devices, meta)

    def _export_json(self):
        path = filedialog.asksaveasfilename(defaultextension=".json", initialfile="informe.json",
                                            filetypes=[("JSON", "*.json")])
        if path:
            self._export(lambda devices, summary: report.export_json(devices, summary, path), path)

    def _export_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="informe.csv",
                                            filetypes=[("CSV", "*.csv")])
        if path:
            self._export(lambda devices, _summary: report.export_csv(devices, path), path)

    def _export(self, fn, path):
        try:
            fn(*self._report_data())
            note = " (anonimizado)" if self.anonymize.get() else ""
            self.status.configure(text=f"Guardado en {path}{note}")
        except OSError as e:
            messagebox.showerror("No se pudo guardar", str(e))

    # ---------------- utilidades ----------------

    @staticmethod
    def _set_text(widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", text)
        widget.configure(state="disabled")

    @staticmethod
    def _append(widget, text):
        widget.configure(state="normal")
        widget.insert("end", text)
        widget.see("end")
        widget.configure(state="disabled")


def main():
    root = tk.Tk()
    try:
        ttk.Style(root).theme_use("vista" if os.name == "nt" else "clam")
    except tk.TclError:
        pass
    ScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
