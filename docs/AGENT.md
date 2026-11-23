# AGENT.md — Contexto del proyecto para agentes de IA

> Fichero vivo: actualízalo al terminar cada bloque de trabajo (qué se hizo, qué
> se decidió y qué queda). Es el punto de partida para cualquier sesión nueva.

## Qué es

**Escáner de Vulnerabilidades IoT** — práctica de *Desarrollo de Herramientas de
Ciberseguridad* (autor: Oscar Jiang Lin). Herramienta en Python + Scapy que
descubre dispositivos de una red local, los perfila de forma pasiva por su
tráfico, propone qué tipo de dispositivo es cada uno y genera un informe con
alertas de seguridad.

Documento de planteamiento: `Desarrollo de Herramientas de Ciberseguridad.pdf`
(no está en el repo; lo tiene el autor). Puntos clave del PDF:

- La IA **no** forma parte del pipeline crítico: solo apoyo al desarrollo y, en
  el Hito 5 (opcional), triaje marcado siempre como "sugerencia no verificada".
- Riesgo explícito a evitar: inyección vía campos de texto de la red
  (hostname, banners). Todo texto de la red se sanea.
- Commits separados por módulo, indicando qué partes se generaron/revisaron con IA.
- Validación: pruebas funcionales, revisión de seguridad, flake8/bandit.
- Debe existir un `AI_USAGE.md` con los prompts relevantes y qué código es asistido.

**Uso legal:** solo en redes propias o con autorización explícita.

## Estado de los hitos

| Hito | Contenido | Estado |
|------|-----------|--------|
| 1 | ARP scan, autodetección de interfaz/CIDR, fabricante por OUI, fallback a solo-escucha si no responde nadie | ✅ Hecho |
| 2 | Sniffing pasivo por MAC; TCP/UDP/DNS/DHCP/mDNS/SSDP; hostname por DHCP opt.12 y mDNS. Ampliado con NTP, TLS (SNI), IPv6 (Matter/Thread), WS-Discovery/ONVIF y TXT de mDNS (modelo y firmware) | ✅ Hecho |
| 3 | Tabla de reglas → etiquetas candidatas con confianza (suma de pesos de las evidencias) | ✅ Hecho |
| 4 | Tabla por consola, JSON/CSV, resumen (recuentos, protocolos top, alertas) | ✅ Hecho |
| 5 | Triaje asistido por IA (datos anonimizados y saneados) | ⏳ Pendiente (opcional) |
| 6 | Pruebas en laboratorio real vs. Wireshark, casos de prueba, memoria, `AI_USAGE.md` | 🔄 En curso: primera prueba en red compartida (2026-11-19) |

Tests: **213 pasan** (`pytest`), con tráfico sintético; no requieren root ni red. Cobertura del
paquete `iot_scanner`: 94 %. CI en GitHub Actions (`.github/workflows/ci.yml`) en cada push.

## Estructura

```
README.md               portada + manual de uso (GUI, CLI, tests, limitaciones)
.github/workflows/ci.yml  CI: pytest con cobertura (>= 85 %), flake8 y bandit (Python 3.12 y 3.14)
.venv/                  entorno virtual (en la raíz, ignorado por git)
programa/               todo el código (ejecutar desde aquí)
  net_device_scanner.py CLI / punto de entrada (argparse)
  gui.py                interfaz gráfica tkinter; build_argv() traduce la ventana a argumentos
                        de la CLI y run_analysis() reutiliza parse_args/analyze (mismo flujo)
  abrir_interfaz.bat    lanzador Windows con doble clic: pide administrador (UAC); si no existe
                        ..\.venv lo crea (py -3 o python) e instala requirements.txt; si falta
                        scapy lo reinstala; abre gui.py con pythonw
  requirements.txt      lo que necesita el programa (scapy); lo instala el lanzador
  requirements-dev.txt  + pytest, pytest-cov, flake8, bandit
  requirements.lock     versiones exactas probadas (pip freeze); lo usa la CI
  iot_scanner/
    device.py           dataclass Device (modelo común a todos los módulos)
    discovery.py        Hito 1: guess_network, validate_network, vendor_from_mac, arp_scan
    sniffer.py          Hito 2: PassiveSniffer, sanitize_text, tls_sni, _parse_txt, sniff_live, sniff_pcap
    heuristics.py       Hito 3: load_rules/use_rules (lee rules.json), evaluate_rule, classify
    rules.json          reglas, pesos y umbrales (editable; --rules carga otro fichero)
    logsetup.py         logging común CLI/GUI: consola [*]/[!] y --log fichero
    report.py           Hito 4: build_alerts, build_cve_list, build_summary, print_*, export_json,
                        export_csv, anonymize (seudónimos HMAC para --anonymize)
    evaluate.py         Hito 6: plantilla de verdad y métricas (python -m iot_scanner.evaluate)
    visual.py           informe HTML con gráficas SVG (tipos, riesgo/alertas, línea de tiempo); sin JS, CSP
    psl.py              registrable_domain (eTLD+1) con public_suffix_list.dat (MPL-2.0)
    vulns.py            --cve: Client (caché + ritmo NVD), find_products (modelo -> CPE),
                        product_cves, assess (certeza), version_in_range, load_kev, lookup_all
  tests/
    lab_packets.py      tráfico sintético del "laboratorio" (cámara, Chromecast, enchufe Tuya,
                        sensor ESP32 MQTT, bombilla Matter por IPv6, dispositivo con hostname
                        y SNI maliciosos); client_hello() construye un TLS ClientHello; genera .pcap.
                        extra_rule_packets(): un dispositivo por cada regla restante (15/15)
    conftest.py         restaura el logger entre tests
    test_scanner.py     tests por hito + test de la CLI con --pcap
    test_gui.py         tests de la interfaz (se salta si no hay pantalla)
ejemplos/               salida de demostración, solo tráfico sintético
  ejemplo_lab.pcap, ejemplo_informe.json, ejemplo_informe.csv
docs/                   apuntes .md
  AGENT.md              este fichero
  AI_USAGE.md           registro del uso de IA (lo exige el PDF)
  programa_codigos.md   teoría -> línea de código
```

`docs/programa_codigos.md` mapea cada concepto teórico a la línea
de código que lo aplica (Hitos 1-3, ampliaciones y mejoras de Qwen; Hito 4 pendiente).

Las capturas `*.pcap` están en `.gitignore` salvo las de `ejemplos/`; la de ejemplo se
regenera desde `programa/` con `python -m tests.lab_packets` (escribe en `../ejemplos/`). No subir informes de la red real
(llevan IPs, MACs y hostnames).

Flujo: interfaz/red → ARP scan (+OUI) → [0 respuestas ⇒ solo-escucha] →
sniffing pasivo → extracción de metadatos → heurísticas → informe.

## Decisiones de diseño (y por qué)

- **`ports_src` vs `ports_dst`**: en pasivo, el puerto destino indica a qué se
  *conecta* el dispositivo (cliente) y el puerto origen de un SYN+ACK (o UDP <1024)
  indica qué *sirve*. Las alertas de "puerto sensible abierto" usan `ports_src`;
  los de cliente (p. ej. MQTT 1883 sin TLS) van aparte.
- Puertos efímeros (≥49152) no se guardan en `ports_dst` para reducir ruido.
- Origen multicast/broadcast y la MAC propia se ignoran.
- Conjuntos limitados a 64 elementos por dispositivo (`MAX_ITEMS`).
- `sanitize_text`: lista blanca de caracteres + recorte a 64 chars en todo texto
  de la red. El CSV además neutraliza fórmulas (`=`, `+`, `-`, `@`).
- MAC con bit U/L activo ⇒ "MAC aleatoria/privada" (sin OUI real).
- La red autodetectada nunca es mayor que /24 para no lanzar 65k ARPs por error.
- **Pesos de las evidencias** (2026-10-25): cada pista vale según lo específica que es del
  tipo (idea del cociente de verosimilitud): fuerte = 3 (puertos propietarios como
  37777/6668/8009, servicios mDNS específicos, dominios de la nube del fabricante),
  media = 2 (puertos de protocolo como 554/1883, texto en hostname o banner), débil = 1
  (puertos genéricos 80/443/1900, texto que solo sale del fabricante por OUI).
  Tablas `STRONG_PORTS`, `WEAK_PORTS`, `MEDIUM_MDNS` en `heuristics.py`.
- **TXT de mDNS** (2026-11-16): primer paso hacia la búsqueda de CVE, que necesita **modelo** y,
  para tener certeza, **versión de firmware** (niveles de certeza: fabricante < modelo < modelo
  + firmware). Se guardan todos los pares en `mdns_txt` y solo se interpretan claves conocidas
  (`TXT_MODEL_KEYS`, `TXT_FIRMWARE_KEYS`); `txtvers` (formato) y `ve` de Chromecast
  (protocolo) **no** son firmware. El modelo cuenta como texto propio (+2) en las reglas. Con
  `--anonymize` solo quedan las claves de `SAFE_TXT_KEYS` (lista blanca): `id`, `mac`, `fn`,
  `note`… identifican al equipo o al usuario.
- **Búsqueda de CVE** (`--cve`, 2026-11-16): NVD por CPE + CISA KEV, aparte de las alertas.
  Modelo → CPE con el diccionario de NVD, aceptando solo productos cuyo nombre aparece tal cual
  en el modelo; software por servicio mDNS (`SERVICE_PRODUCTS`: ESPHome). Certeza
  **modelo+firmware** (versión en el rango), **modelo** (sin versión o sin rango) o descartado
  (versión fuera del rango). KEV solo **marca**: buscar en KEV por fabricante da ruido (Google →
  decenas de Chromium). Nivel **fabricante (suposición)**, añadido a petición del autor: sin
  modelo (o sin CPE para él), CVE de **hardware** (`cpe:2.3:h:marca`) de los últimos 2 años, 5
  como mucho; marca sacada del OUI con `cpe_vendor()`. Alerta ALTA solo si KEV +
  modelo+firmware (el nivel fabricante nunca alerta). Solo salen a internet modelos, fabricantes y nombres CPE. Caché de 24 h en
  `~/.cache/iot_scanner`; 6 s entre consultas a NVD (0,6 s con clave). La clave se lee de
  `NVD_API_KEY` o de `programa/nvd_api_key.txt` (en `.gitignore`; `read_api_key()`), solo va
  en las peticiones a NVD y nunca se registra. Tests con
  NVD/KEV simulados (`tests/test_vulns.py`, CVE inventados CVE-1999-9xxx).
- **SSDP** (2026-11-19, propuesta de Qwen): `NT` (NOTIFY) y `ST` (respuesta) dan el tipo UPnP
  (`upnp_types`); el `ST` de un `M-SEARCH` no cuenta (es quien busca). `parse_server_banner()`
  separa SO (núcleo), protocolo, librería (`software`: miniupnpd, libupnp, udhcp…) y producto
  (`firmware`). Campo `upnp` en las reglas (+3, una vez aunque haya varios tipos). Alerta MEDIA
  por UPnP IGD/WANIPConnection. `--cve` busca también las librerías (`SOFTWARE_CPE`) con su
  versión. Modelo de amenazas en `docs/THREAT_MODEL.md`.
- **Huella DHCP y EUI-64** (2026-11-19, propuestas de Qwen): la opción 55 se guarda en orden como
  `dhcp_fingerprint` ("1,3,6,15") y el campo `dhcp_fp` de las reglas la compara exacta (+3). No hay
  reglas con huellas todavía: se tomarán de los dispositivos reales (Hito 6), no se inventan.
  `eui64_global` marca una IPv6 **global** con la MAC del equipo dentro (alerta BAJA); en
  link-local no cuenta (no sale de la red local).
- **Propuestas de Kiro** (2026-11-19): `parse_client_hello()` da SNI y **JA3** (sin GREASE; sin
  huella si el ClientHello llega partido); campo `ja3` en las reglas. **DHCPv6** desde el puerto
  546: opción 39 (hostname, sin pisar el de DHCPv4/mDNS) y 16 (banner `DHCPv6:`). **Riesgo**
  ALTO/MEDIO/BAJO por dispositivo (`report.device_risk`); los CVE por fabricante no cuentan.
  **`--anonymize`** deja DNS y SNI (y sus evidencias) en el dominio registrable con la Public
  Suffix List copiada en `iot_scanner/public_suffix_list.dat` (`psl.py`; actualizar con curl).
- **WS-Discovery**: `Hello`/`Bye`/`ProbeMatches` los envía el dispositivo descubierto (tipos +
  scopes ONVIF); `Probe`/`Resolve` son de quien busca y no lo convierten en cámara. El XML se
  lee con regex acotadas (no con un parser XML: XXE/expansión de entidades), máx. 8 KB.
  El tipo WS-Discovery es pista fuerte (+3).
- Confianza sobre la **suma de pesos**: 1-2 = baja, 3-4 = media, ≥5 = alta. Máx. 3 etiquetas.
  Cada evidencia lleva su peso en el informe (`sirve puerto 554 (+2)`).
- Los pesos solo afectan a la **identificación**; las alertas de `report.py` no cambian
  (el 80 pesa poco para saber qué es, pero sigue siendo "web sin HTTPS").
- Regex de texto solo al **inicio de palabra** (`(?<![a-z])`): `esp` no casa con
  `despacho-pc`; por la derecha no se limita para no perder `IPCamera`.
- Un puerto que el dispositivo sirve no vuelve a contar como cliente en la misma regla
  (un SSDP 1900 → 1900 es una pista, no dos).
- Pesos y umbrales son juicio experto sin calibrar: medir en el Hito 6 (conteo frente a
  pesos, aciertos y falsos positivos).
- `--pcap` permite análisis offline reproducible (comparar con Wireshark en Hito 6).
- **NTP**: el rol se decide por el campo `mode` (3 cliente, 4/5 servidor), no por el
  puerto, porque ntpd usa el 123 también como origen del cliente.
- **TLS SNI**: parser manual del ClientHello (sin cargar la capa TLS de Scapy ni
  dependencias); solo el primer segmento TCP. El SNI cuenta como dominio en las reglas
  (misma regex que DNS, una sola evidencia).
- **Matter/Thread**: se ve lo que llega por IP (mDNS sobre IPv6, UDP 5540); los nodos
  Thread no, solo su border router (`_meshcop._udp`).

### Mejoras propuestas por Qwen (2026-10-26, implementadas por Claude)

El autor pasó una lista de mejoras de **Qwen** (otro asistente de IA) y eligió estas. Se
documentan como propuestas de Qwen; los ajustes respecto a la propuesta son de Claude:

- **Reglas en `rules.json`** (Qwen proponía YAML o JSON): JSON para no añadir PyYAML ni el
  riesgo de cargar YAML. Se validan al cargar (campos desconocidos, puertos, regex) y
  `--rules` carga otro fichero. La clasificación del laboratorio es idéntica a la anterior.
- **logging en vez de print()**: progreso y avisos a stderr (`[*]`, `[!]`, `[.]` con `-v`) y a
  fichero con `--log`; la tabla y el resumen siguen en stdout. La GUI usa un handler propio.
- **`--anonymize`** (Qwen: "hash SHA-256 con sal"): HMAC-SHA256 con clave aleatoria por
  informe, no guardada; un hash con sal de una IPv4 se revierte por fuerza bruta. Seudonimiza
  MAC, IP, IPv6, hostname, nombre ONVIF, interfaz y ruta del pcap; solo en JSON/CSV
  exportados (casilla en la GUI). El `--log` y la consola mantienen los datos reales.
- **Rate limiting ARP** (Qwen: `inter=0.05`): `--arp-interval`, 0,01 s por defecto (un /24 tarda
  ~2,5 s más); con 0,05 s serían ~13 s. Como mucho son 254 ARPs: no era un "mini-DoS".
- **Dependencias fijadas** (Qwen citaba scapy 2.6.1; se usa 2.8.0): `requirements.lock` con
  `pip freeze`; `requirements.txt` solo con scapy para el lanzador y `requirements-dev.txt`
  con las herramientas (bandit trae PyYAML, que no debe romper la instalación de la GUI).
- **CI y cobertura**: GitHub Actions con pytest (`--cov-fail-under=85`), flake8 y bandit.
  Cobertura de **reglas** (lo que pedía Qwen, ≥ 80 %): 15 de 15 con `extra_rule_packets()`.
- **Filtro en la tabla de la GUI**: `detach`/`reattach` del Treeview mientras se escribe.
- Descartadas por el autor: `mypy` (poco valor sin anotaciones y con Scapy sin tipos) y
  resultados en tiempo real en la GUI (coste alto frente al Hito 6).

## Cómo ejecutar

```bash
python -m venv .venv                                       # en la raíz del repo
.venv/Scripts/python -m pip install -r programa/requirements.lock  # versiones exactas (o requirements-dev.txt)
cd programa
../.venv/Scripts/python -m pytest -q --cov=iot_scanner --cov-report=term-missing
../.venv/Scripts/python -m flake8 --max-line-length 120 .
../.venv/Scripts/python -m bandit -q -r . -s B101
../.venv/Scripts/python -m tests.lab_packets
../.venv/Scripts/python net_device_scanner.py --pcap ../ejemplos/ejemplo_lab.pcap -o informe.json --csv informe.csv
```

Captura en vivo: Windows necesita **Npcap** y consola de administrador; Linux/Mac `sudo`.
Opciones: `-i`, `-n`, `-t`, `--arp-timeout`, `--arp-interval`, `--sniff-only`, `--no-sniff`,
`--pcap`, `--save-pcap`, `-o`, `--csv`, `--html`, `--anonymize`, `--cve`, `--cve-cache`, `--rules`, `--log`, `-v`,
`--list-ifaces`.

## Entorno y trampas conocidas

- Python 3.14 en el `.venv` de la raíz (2026-10-25; ignorado por git); Scapy 2.8.0. El
  `python` del PATH de este equipo es el acceso directo de la Microsoft Store y no funciona.
- `AsyncSniffer` de Scapy 2.8 no admite `timeout` (el plazo lo lleva `sniff_live`).
- El logger `iot_scanner` no propaga (CLI/GUI lo configuran); en tests, `conftest.py` lo
  restaura y los tests que leen mensajes usan `caplog.set_level("INFO", logger="iot_scanner")`.
- En Scapy ≥2.5 las secciones DNS (`an`, `qd`, `ar`) son **listas**: construir
  respuestas con `an=[DNSRR(...), DNSRR(...)]`, no encadenando con `/` (si no,
  al serializar solo se cuenta el primer registro).
- `conf.manufdb._get_manuf` devuelve la propia MAC si no la conoce; se trata como
  "desconocido".

## Pendiente / siguientes pasos

- [x] `requirements.txt` y `README.md` con uso y ejemplo.
- [x] `AI_USAGE.md` (lo exige el PDF). Fila del prototipo inicial completada el 2026-10-26: generado por Claude a partir del PDF, revisado por encima (fecha exacta y prompt no conservados).
- [x] `flake8 --max-line-length 120` sin avisos.
- [x] `bandit` (2026-10-26, bandit 1.9.4 con Python 3.14): `bandit -r programa -s B101` sin
  avisos. B104 eran falsos positivos por el literal "0.0.0.0" → `is_unspecified()`; B110
  (`except: pass`) → excepciones concretas o retorno explícito.
- [x] Commits separados por hito con etiqueta `[IA]` en la rama `hitos-1-4`; PR #1 hacia `main` abierto.
- [x] Interfaz gráfica (`gui.py`). Escucha en vivo parable (2026-10-26): `AsyncSniffer`, botón
  "■ Detener" en la GUI y Ctrl+C en la CLI; se analiza lo capturado hasta el corte.
- [x] WS-Discovery / ONVIF (2026-10-26): tipo y modelo de cámaras, impresoras y Windows.
- [x] Mejoras de Qwen (2026-10-26): `rules.json`, logging, `--anonymize`, `--arp-interval`,
  `requirements.lock`, CI con cobertura y filtro en la GUI (ver "Mejoras propuestas por Qwen").
- [x] CI en GitHub (2026-10-26): el primer run falló en Ubuntu porque `os.path.basename` no
  quitaba una ruta de Windows en `--anonymize` (fallo real de privacidad, invisible en Windows);
  corregido en `5c29e70` y la CI pasa en Python 3.12 y 3.14.
- [x] Regenerar `ejemplos/` (2026-11-16): laboratorio + `extra_rule_packets()` e informes con `--cve`.
- [x] TXT de mDNS: modelo y firmware (2026-11-16).
- [x] Versiones de los banners SSDP `SERVER` y DHCP (`udhcp`), firmware frente a librería (2026-11-19).
- [ ] Límite de dispositivos (riesgo residual de `THREAT_MODEL.md`: inundación de MAC falsas).
- [ ] Hito 6: anotar la huella DHCP (opción 55) y la JA3 de cada dispositivo real y crear reglas
  `dhcp_fp` y `ja3`.
- [x] Búsqueda de vulnerabilidades `--cve` (2026-11-16): NVD por CPE + KEV, caché, certeza
  modelo / modelo+firmware / fabricante (suposición: CVE recientes de hardware de la marca).
- [ ] CVE: más software en `SERVICE_PRODUCTS` (Shelly, Tasmota…) y probar con los
  dispositivos reales del laboratorio cuántos se emparejan con un CPE (Hito 6).
- [ ] Futuro: `Probe` WS-Discovery activo opcional (en pasivo solo se ve el `Hello` de los
  dispositivos que se conectan durante la escucha) y buscar CVE por el modelo ONVIF.
- [x] `--save-pcap` (2026-11-19): guardar la escucha en vivo para Wireshark y para repetir el análisis.
- [x] Hito 6, primera prueba (2026-11-19, red compartida 10.1.193.0/24): coinciden 156/156
  dispositivos y 23/23 TXT; corregidos la IP pública del router (manda el ARP, privadas antes que
  públicas) y los falsos positivos UPnP por `M-SEARCH` (fuera `client_ports: [1900]`).
- [x] Herramientas del Hito 6 (2026-11-23): `first_seen`/`last_seen` y `iot_scanner.evaluate`
  (plantilla de verdad y métricas por regla y por confianza).
- [ ] Hito 6: prueba real con los 3 dispositivos IoT del laboratorio y comparación con Wireshark.
  Método: capturar una vez (`--save-pcap` o Wireshark) y analizar ese mismo fichero con `--pcap`;
  preferible con el portátil como punto de acceso para ver el unicast.
- [ ] Hito 5 (opcional): triaje con IA sobre datos anonimizados y ya saneados.
- [ ] Futuro: capturar el **tráfico unicast** de los dispositivos. Hoy, en una red con
  switch o WiFi, solo llega el tráfico propio + broadcast/multicast (ARP, DHCP, mDNS,
  SSDP); el unicast cámara ↔ nube (puertos, DNS, SNI, NTP) no pasa por el portátil y los
  tests lo dan por visto porque el tráfico es sintético. Opciones: port mirroring en un
  switch gestionable, el portátil como punto de acceso (hotspot) con el IoT conectado a él,
  o un hub. Documentar en el informe/memoria qué modo de captura se usó.

## Registro de sesiones

- **2026-10-18** — Lectura del PDF. Refactor del script único en el paquete
  `iot_scanner` e implementación de los hitos 1-4 con tests (18 OK) y una captura
  de ejemplo. Creado este `AGENT.md`. Trabajo asistido por Claude (Claude Code).
  Después: README, requirements, AI_USAGE.md, flake8 limpio, 6 commits por hito
  en la rama `hitos-1-4` subida a GitHub.
- **2026-10-21** — Revisión guiada de los hitos 1-2 con el autor (`programa_codigos.md`).
  Ampliación del sniffer: NTP (servidores y rol por `mode`), TLS SNI, IPv6 y reglas
  Matter / border router Thread. Tests 18 → 26, flake8 limpio. Asistido por Claude
  (Claude Code).
- **2026-10-25** — Revisión del Hito 3 con el autor: pesos por especificidad de la pista,
  regex con inicio de palabra y sin doble conteo servidor/cliente. Tests 26 → 31,
  flake8 limpio. Asistido por Claude (Claude Code). Subido a `hitos-1-4`.
- **2026-10-25** — Interfaz gráfica `gui.py` (tkinter, sin dependencias nuevas) y lanzador
  `abrir_interfaz.bat`. El análisis corre en un hilo y sus `print` se redirigen a la pestaña
  Registro. Tests 31 → 34 (`tests/test_gui.py`, se salta si no hay pantalla). Asistido por
  Claude (Claude Code).
- **2026-10-25** — Reorganización del repo: `programa/` (código y tests), `ejemplos/`
  (pcap sintético + informes JSON/CSV, ahora versionados) y `docs/` (apuntes .md). Se quita
  la carpeta doble `Proyecto4loT/Proyecto4loT`; el venv pasa a la raíz. El manual de uso
  queda en el `README.md` de la raíz. 34 tests OK. Asistido por Claude (Claude Code).
- **2026-10-25** — `abrir_interfaz.bat` prepara el entorno la primera vez (el `.venv` no se
  sube a git). La GUI avisa en ventana si falta scapy (con pythonw no hay consola) y si no hay
  Npcap (`conf.use_pcap`). Probado en una copia limpia sin `.venv` (salvo el paso UAC).
- **2026-10-26** — Pendientes sueltos: fila del prototipo en `AI_USAGE.md`; `bandit` sin avisos;
  WS-Discovery/ONVIF (sniffer, reglas, alerta, CSV/GUI); escucha parable con `AsyncSniffer`
  (en Scapy 2.8 no admite `timeout`: el plazo lo lleva el bucle; probado con captura real).
  Tests 34 → 42. Asistido por Claude (Claude Code).
- **2026-10-26** — Mejoras propuestas por **Qwen** elegidas por el autor e implementadas por
  Claude (Claude Code): reglas en `rules.json`, logging, `--anonymize` (HMAC), `--arp-interval`,
  dependencias fijadas, CI con cobertura (92 %; reglas 15/15) y filtro en la GUI. Tests 42 → 55.
- **2026-10-26** — Primer run de la CI: fallo en Linux por la ruta del pcap en `--anonymize`
  (`os.path.basename` no separa por `\`); corregido y CI en verde. Acciones a checkout@v5 y
  setup-python@v6 (Node 20 obsoleto).
- **2026-11-16** — Análisis de vulnerabilidades, primer paso: lectura de los TXT de mDNS
  (modelo y firmware, con exclusiones `txtvers`/`ve` y lista blanca al anonimizar). Prueba
  manual de NVD y CISA KEV para planificar `--cve`. Tests 55 → 60. Asistido por Claude.
- **2026-11-16** — Búsqueda de CVE (`--cve`): `vulns.py` con NVD por CPE y CISA KEV, caché,
  ritmo de NVD y nivel de certeza; sección aparte en consola/JSON/CSV y pestaña CVE en la GUI;
  alerta solo con KEV + modelo+firmware. Probado contra NVD real con el laboratorio sintético.
  Tests 60 → 79. Asistido por Claude.
- **2026-11-16** — `--cve`: nivel **fabricante (suposición)** con CVE recientes de hardware de la
  marca (a petición del autor); clave de NVD en `programa/nvd_api_key.txt` (en `.gitignore`);
  `ejemplos/` regenerado (24 CVE en el ejemplo: 9 por modelo, 15 por fabricante). Tests 80 → 89.
- **2026-11-19** — Segunda lista de **Qwen**: SSDP (tipos UPnP, regla y alerta IGD, versiones del
  `SERVER` y de `udhcp`, CVE de librerías) y `docs/THREAT_MODEL.md` (STRIDE). Descartadas: sal
  persistente, Aho-Corasick, mypy. Tests 89 → 107. Implementado por Claude.
- **2026-11-19** — Tercera lista de **Qwen**: huella DHCP (opción 55, campo `dhcp_fp`) y alerta
  EUI-64 en IPv6 global. La de TXT de mDNS ya estaba. Tests 107 → 127. Implementado por Claude.
- **2026-11-19** — Lista de **Kiro**: JA3, DHCPv6 (39 y 16), riesgo combinado por dispositivo y
  eTLD+1 al anonimizar (Public Suffix List en el repo). Tests 127 → 159. Implementado por Claude.
- **2026-11-19** — `--save-pcap` y casilla en la GUI: la escucha en vivo se guarda paquete a
  paquete (también lo del propio equipo); preparación del Hito 6. Tests 159 → 169. Asistido por Claude.
- **2026-11-19** — Hito 6, primera prueba real frente a Wireshark en una red compartida: dos
  fallos corregidos (IP del router, regla UPnP). Tests 169 → 188. Asistido por Claude.
- **2026-11-23** — Hito 6: horas de primer/último paquete por dispositivo y script de evaluación
  (`iot_scanner/evaluate.py`). Tests 188 → 196. Asistido por Claude.
- **2026-11-23** — GUI: tabla agrupada en carpetas por tipo ("Sin identificar" al final y
  cerrada); revisada en pantalla por primera vez (casillas, Riesgo, CVE). Tests 196 → 197.
- **2026-11-23** — Informe visual (propuesta de **Qwen**): `iot_scanner/visual.py`, `--html` y botón
  *Ver gráficas* (HTML temporal borrado al cerrar). SVG sin librerías, escapado y CSP sin scripts.
  Tests 197 → 207.
- **2026-11-23** — GUI: ventana más alta, tabla de 15 filas y nombre del equipo en la carpeta (la
  detección no había cambiado: se comprobó con 4 versiones). Tests 207 → 208.
- **2026-11-23** — GUI: sin hostname, la columna de carpeta muestra el fabricante en vez de repetir
  la IP (`row_name`); cabecera "Tipo / equipo". Tests 208 → 209.
- **2026-11-23** — Paquetes por protocolo de descubrimiento en el resumen (`summary["packets"]`) y aviso
  si no llega mDNS o SSDP (`report.packet_hints`). Motivo: escucha en la universidad sin ningún Apple;
  la captura del 19 da 18 Apple, todos por mDNS. Tests 209 → 213.
