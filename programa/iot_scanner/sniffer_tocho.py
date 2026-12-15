#!/usr/bin/env python3
"""
sniffer_tocho.py — sniffer simple que imprime el resumen de cada paquete.

Sin red: por defecto captura en vivo en TODAS las interfaces (incluida la de
loopback), así que ve tráfico aunque no estés conectado a ninguna WiFi/LAN. Con
--pcap lee los paquetes de una captura guardada, sin tocar la red.

Modo monitor (--monitor, SOLO Linux): pone la interfaz WiFi a escuchar las tramas
802.11 de TODAS las redes del aire, sin asociarse a ninguna. Necesita Linux con un
chip que soporte monitor (p. ej. tras `airmon-ng start wlan0`). NO funciona en
Windows (Npcap da solo modo managed) ni en WSL (no ve la tarjeta WiFi física).

    python iot_scanner/sniffer_tocho.py                 # todas las interfaces (necesita admin)
    python iot_scanner/sniffer_tocho.py -i eth0          # una interfaz concreta
    python iot_scanner/sniffer_tocho.py --pcap captura.pcap   # offline, sin red ni admin
    sudo python3 iot_scanner/sniffer_tocho.py -i wlan0mon -m  # modo monitor (Linux)
"""

import argparse

from scapy.all import Dot11, Dot11Beacon, Dot11Elt, get_if_list, sniff


def describe(packet):
    """Línea para cada paquete; a los beacon 802.11 les saca la red (SSID/BSSID)."""
    if packet.haslayer(Dot11Beacon):
        ssid = packet[Dot11Elt].info.decode(errors="ignore") if packet.haslayer(Dot11Elt) else ""
        return f"[AP] {packet[Dot11].addr2}  SSID={ssid or '<oculto>'}"
    return packet.summary()


def packet_handler(packet):
    print(describe(packet))


def sniff_all(iface=None, pcap=None, monitor=False, prn=packet_handler):
    """Lee un .pcap (offline) o captura en vivo; sin interfaz, en todas a la vez."""
    if pcap:
        return sniff(prn=prn, offline=pcap, store=False)
    return sniff(prn=prn, iface=iface or get_if_list(), monitor=monitor, store=False)


def main(argv=None):
    p = argparse.ArgumentParser(description="Sniffer simple: resume cada paquete capturado")
    p.add_argument("--pcap", help="Lee los paquetes de un .pcap (offline, no necesita red)")
    p.add_argument("-i", "--iface", help="Captura solo en esta interfaz (por defecto: todas)")
    p.add_argument("-m", "--monitor", action="store_true",
                   help="Modo monitor 802.11: todas las redes del aire, sin conectarse (solo Linux)")
    args = p.parse_args(argv)
    if args.monitor and not args.iface:
        p.error("--monitor necesita la interfaz WiFi en -i (p. ej. -i wlan0mon)")
    sniff_all(iface=args.iface, pcap=args.pcap, monitor=args.monitor)


if __name__ == "__main__":
    main()


"""
### Explicación:
sniff(prn=packet_handler, iface="any", store=False)`:
Esta línea comienza
a capturar paquetes del adaptador de red en modo promiscuo.
El parámetro `iface="any"` indica que se debe usar cualquier interfaz de red disponible.
La función `prn` es llamada para cada paquete capturado, y `store=False` asegura que
los paquetes no se guarden en memoria (si no los necesitas mantener).


#packet_handler(packet)`: Esta función imprime un resumen de cada paquete en la consola.
Puedes modificar esta función para procesar los paquetes según sea necesario.

### Ejecución del Script:
#Para ejecutar el script, simplemente ejecútalo en tu entorno Python.
 Debería capturar paquetes de manera pasiva hasta que lo detengas manualmente
 (por ejemplo, presionando Ctrl+C).

#Si deseas capturar paquetes de una interfaz específica o tienes más control
sobre la captura, puedes usar el nombre de la interfaz:
"""
