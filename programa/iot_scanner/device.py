"""Modelo de datos común: un dispositivo observado en la red."""

from dataclasses import dataclass, field
from datetime import datetime, timezone

# Límite de elementos por conjunto para que un dispositivo ruidoso no infle la memoria
MAX_ITEMS = 64


def iso_time(epoch):
    """Hora local legible con zona ("2026-11-19T18:30:04+01:00"), o None."""
    if epoch is None:
        return None
    moment = datetime.fromtimestamp(epoch, tz=timezone.utc)
    try:
        moment = moment.astimezone()     # hora local
    except (OSError, OverflowError, ValueError):
        pass                             # Windows no convierte fechas muy antiguas: se deja en UTC
    return moment.isoformat(timespec="seconds")


@dataclass
class Device:
    mac: str
    ip: str | None = None
    vendor: str = "desconocido"
    hostname: str | None = None
    source: str = "arp"                            # "arp" o "pasivo"
    protocols: set = field(default_factory=set)
    ports_dst: set = field(default_factory=set)    # puertos a los que se conecta (cliente)
    ports_src: set = field(default_factory=set)    # puertos que sirve (servidor)
    dns_queries: set = field(default_factory=set)  # dominios que resuelve
    mdns_services: set = field(default_factory=set)  # p.ej. _googlecast._tcp
    mdns_queries: set = field(default_factory=set)   # servicios por los que pregunta (busca, no ofrece)
    banners: set = field(default_factory=set)      # SSDP SERVER, DHCP vendor class...
    ipv6: set = field(default_factory=set)         # direcciones IPv6 (Matter/Thread usan IPv6)
    tls_sni: set = field(default_factory=set)      # servidores TLS a los que se conecta (SNI)
    ntp_servers: set = field(default_factory=set)  # servidores NTP que consulta
    wsd_types: set = field(default_factory=set)    # tipos WS-Discovery (NetworkVideoTransmitter...)
    mdns_txt: set = field(default_factory=set)     # registros TXT de mDNS ("clave=valor")
    models: set = field(default_factory=set)       # modelo anunciado (TXT md=, model=, ty=...)
    firmware: set = field(default_factory=set)     # versión de firmware anunciada (TXT ver=, fw_id=...)
    upnp_types: set = field(default_factory=set)   # tipos UPnP anunciados por SSDP (InternetGatewayDevice...)
    software: set = field(default_factory=set)     # librerías con versión (miniupnpd/2.1, udhcp/1.24.1)
    dhcp_fingerprint: set = field(default_factory=set)  # DHCP opción 55 en orden ("1,3,6,15,28")
    eui64_global: bool = False                     # IPv6 global con la MAC dentro (EUI-64)
    ja3: set = field(default_factory=set)          # huella JA3 (MD5) de sus ClientHello TLS
    cves: list = field(default_factory=list)       # rellenado por vulns (--cve)
    packet_count: int = 0
    first_seen: float | None = None                # hora (epoch) del primer paquete visto
    last_seen: float | None = None                 # hora (epoch) del último paquete visto
    labels: list = field(default_factory=list)     # rellenado por heuristics

    def add(self, attr, value):
        """Añade a un conjunto respetando MAX_ITEMS."""
        s = getattr(self, attr)
        if value is not None and value != "" and (value in s or len(s) < MAX_ITEMS):
            s.add(value)

    def seen(self, when):
        """Anota la hora de un paquete (la de la captura, no la del análisis)."""
        if when is None:
            return
        when = float(when)
        if self.first_seen is None or when < self.first_seen:
            self.first_seen = when
        if self.last_seen is None or when > self.last_seen:
            self.last_seen = when

    def to_dict(self):
        return {
            "ip": self.ip,
            "mac": self.mac,
            "vendor": self.vendor,
            "hostname": self.hostname,
            "source": self.source,
            "packet_count": self.packet_count,
            "first_seen": iso_time(self.first_seen),
            "last_seen": iso_time(self.last_seen),
            "protocols": sorted(self.protocols),
            "ports_dst": sorted(self.ports_dst),
            "ports_src": sorted(self.ports_src),
            "dns_queries": sorted(self.dns_queries),
            "mdns_services": sorted(self.mdns_services),
            "mdns_queries": sorted(self.mdns_queries),
            "banners": sorted(self.banners),
            "ipv6": sorted(self.ipv6),
            "tls_sni": sorted(self.tls_sni),
            "ntp_servers": sorted(self.ntp_servers),
            "wsd_types": sorted(self.wsd_types),
            "mdns_txt": sorted(self.mdns_txt),
            "models": sorted(self.models),
            "firmware": sorted(self.firmware),
            "upnp_types": sorted(self.upnp_types),
            "software": sorted(self.software),
            "dhcp_fingerprint": sorted(self.dhcp_fingerprint),
            "eui64_global": self.eui64_global,
            "ja3": sorted(self.ja3),
            "labels": self.labels,
            "cves": self.cves,
        }
