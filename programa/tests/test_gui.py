import gc

import pytest
from scapy.all import wrpcap

import gui
from tests import lab_packets as lab


@pytest.fixture(autouse=True)
def _free_tk_in_main_thread():
    # tkinter solo admite liberar sus variables desde el hilo principal: se recogen aquí
    # y no más tarde desde el hilo de otro test (p. ej. la captura en vivo simulada)
    yield
    gc.collect()


@pytest.fixture
def pcap(tmp_path):
    path = tmp_path / "lab.pcap"
    wrpcap(str(path), lab.lab_packets())
    return str(path)


def test_build_argv_modes():
    assert gui.build_argv("pcap", pcap="x.pcap")[-2:] == ["--pcap", "x.pcap"]
    assert "--sniff-only" in gui.build_argv("sniff-only")
    assert "--no-sniff" in gui.build_argv("arp-only")
    assert "--cve" in gui.build_argv("pcap", pcap="x.pcap", cve=True)
    assert "--cve" not in gui.build_argv("pcap", pcap="x.pcap")
    argv = gui.build_argv("arp+sniff", iface="Wi-Fi", network="192.168.1.0/24", seconds=60)
    assert argv[:2] == ["-t", "60"] and ["-i", "Wi-Fi"] == argv[4:6] and "-n" in argv
    with pytest.raises(ValueError):
        gui.build_argv("pcap")


def test_run_analysis_pcap(pcap):
    devices, summary = gui.run_analysis(gui.build_argv("pcap", pcap=pcap))
    assert summary["mode"] == "pcap"
    assert summary["device_count"] == len(devices) >= 5
    assert devices[lab.CAM].labels


def test_window_shows_results(pcap):
    try:
        root = gui.tk.Tk()
    except gui.tk.TclError:
        pytest.skip("sin pantalla disponible")
    root.withdraw()
    try:
        app = gui.ScannerApp(root)
        devices, summary = gui.run_analysis(gui.build_argv("pcap", pcap=pcap))
        app._finish(devices, summary)

        assert len(app.device_rows()) == len(devices)
        assert len(app.alerts.get_children()) == len(summary["alerts"])
        assert str(app.json_btn["state"]) == "normal"
        assert str(app.stop_btn["state"]) == "disabled"   # solo activo durante la escucha
        app._stop()
        assert app.stop_event.is_set()

        # Filtro de la tabla (propuesta de Qwen)
        app.filter_text.set("hikvision")
        assert app.device_rows() == [lab.CAM]
        assert app.tree.get_children("") == ("grupo:Cámara IP / NVR",)   # carpetas vacías fuera
        app.filter_text.set("")
        assert len(app.device_rows()) == len(devices)

        # Exportar anonimizado
        app.anonymize.set(True)
        anon_devices, anon_summary = app._report_data()
        assert lab.CAM not in anon_devices and anon_summary["anonymized"]

        app.tree.selection_set(lab.CAM)
        app._on_select()
        detail = app.detail.get("1.0", "end")
        assert "Cámara IP" in detail and "554" in detail
        app.tree.selection_set(lab.CAST)
        app._on_select()
        assert "Modelo: Chromecast" in app.detail.get("1.0", "end")
        assert "Dispositivos:" in app.summary_text.get("1.0", "end")

        app.mode.set("pcap")
        app._on_mode_change()
        assert str(app.pcap["state"]) == "normal"
        assert str(app.network["state"]) == "disabled"
    finally:
        root.destroy()


def test_device_table_grouped_by_type(pcap):
    try:
        root = gui.tk.Tk()
    except gui.tk.TclError:
        pytest.skip("sin pantalla disponible")
    root.withdraw()
    try:
        from iot_scanner import report
        from iot_scanner.device import Device
        app = gui.ScannerApp(root)
        devices, _ = gui.run_analysis(gui.build_argv("pcap", pcap=pcap))
        devices["02:00:00:00:00:aa"] = Device(mac="02:00:00:00:00:aa", ip="192.168.1.200")   # sin etiqueta
        devices["02:00:00:00:00:bb"] = Device(mac="02:00:00:00:00:bb", ip="192.168.1.201")
        app._finish(devices, report.build_summary(devices))

        groups = app.tree.get_children("")
        unknown = "grupo:" + gui.UNKNOWN_GROUP
        assert groups[-1] == unknown                                  # Sin identificar, al final
        assert not app.tree.item(unknown, "open")                     # y cerrada
        assert all(app.tree.item(g, "open") for g in groups[:-1])     # las demás, abiertas
        assert app.tree.item(unknown, "text") == f"{gui.UNKNOWN_GROUP}  (2)"
        assert groups[0] == "grupo:Cámara IP / NVR"                   # riesgo ALTO (Telnet): primera
        assert sorted(app.tree.get_children(unknown)) == ["02:00:00:00:00:aa", "02:00:00:00:00:bb"]

        # Filtrar busca también dentro de las carpetas cerradas y las abre
        app.filter_text.set("192.168.1.201")
        assert app.device_rows() == ["02:00:00:00:00:bb"]
        assert app.tree.item(unknown, "open") and "(1 de 2)" in app.tree.item(unknown, "text")
        app.filter_text.set("")
        assert not app.tree.item(unknown, "open")                     # vuelve a cerrarse

        # Ordenar mueve las filas dentro de su carpeta, no entre carpetas
        app._sort_tree(app.tree, "ip", True)
        assert app.tree.get_children("") == groups
        assert app.tree.get_children(unknown) == ("02:00:00:00:00:bb", "02:00:00:00:00:aa")

        # Seleccionar una carpeta muestra su resumen; expandir y contraer todo
        app.tree.selection_set(unknown)
        app._on_select()
        assert "2 dispositivos" in app.detail.get("1.0", "end")
        app._open_groups(True)
        assert all(app.tree.item(g, "open") for g in groups)
        app._open_groups(False)
        assert not any(app.tree.item(g, "open") for g in groups)
    finally:
        root.destroy()


def test_device_rows_show_name_in_folder_column(pcap):
    try:
        root = gui.tk.Tk()
    except gui.tk.TclError:
        pytest.skip("sin pantalla disponible")
    root.withdraw()
    try:
        app = gui.ScannerApp(root)
        devices, summary = gui.run_analysis(gui.build_argv("pcap", pcap=pcap))
        app._finish(devices, summary)
        cast = devices[lab.CAST]
        assert app.tree.item(lab.CAST, "text") == cast.hostname          # nombre del equipo, no vacío
        assert all(app.tree.item(m, "text") for m in app.device_rows())  # ninguna fila sin nombre
        assert int(app.tree["height"]) >= 15                              # sitio para la tabla
    finally:
        root.destroy()


def test_row_name_prefers_hostname_then_vendor():
    from iot_scanner.device import Device
    assert gui.row_name(Device(mac="a", hostname="tv", vendor="LG"), "10.0.0.2") == "tv"
    assert gui.row_name(Device(mac="b", vendor="Intel Corporate"), "10.0.0.3") == "Intel Corporate"
    assert gui.row_name(Device(mac="c"), "10.0.0.4") == "10.0.0.4"                 # desconocido
    assert gui.row_name(Device(mac="d", vendor="MAC aleatoria"), "fe80::1") == "fe80::1"


def test_cve_tab_shows_full_description(pcap):
    try:
        root = gui.tk.Tk()
    except gui.tk.TclError:
        pytest.skip("sin pantalla disponible")
    root.withdraw()
    try:
        app = gui.ScannerApp(root)
        devices, summary = gui.run_analysis(gui.build_argv("pcap", pcap=pcap))
        long_text = "Desbordamiento en el servicio RTSP " * 12      # más de lo que cabe en la celda
        summary["cves"] = [{"id": "CVE-2021-36260", "cvss": 9.8, "kev": True, "certainty": "modelo",
                            "device": "192.168.1.10", "product": "hikvision ds-2cd", "summary": long_text}]
        app.show_results(devices, summary)
        (row,) = app.cve_tree.get_children()
        app.cve_tree.selection_set(row)
        app._on_cve_select()
        detail = app.cve_detail.get("1.0", "end")
        assert long_text.strip() in detail and "CISA KEV" in detail
        assert "https://nvd.nist.gov/vuln/detail/CVE-2021-36260" in detail
    finally:
        root.destroy()
