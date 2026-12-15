# ¿Cuánto hay que escuchar? Identificación pasiva de dispositivos IoT en una red local

Oscar Jiang Lin · Desarrollo de Herramientas de Ciberseguridad · 2026-12-11

## Resumen

Esta investigación mide cuánto tiempo de escucha pasiva hace falta para identificar los dispositivos IoT de una red local sin enviarles nada, y si así se puede detectar que exponen servicios sensibles. Para medirlo se construyó un instrumento en Python y Scapy que agrupa por MAC lo que cada equipo anuncia (ARP, DHCP, mDNS, SSDP, DNS, TLS, IPv6) y lo puntúa con reglas de peso conocido. Se validó frente a Wireshark sobre una captura de una red Wi-Fi compartida (156 de 156 dispositivos coinciden) y se aplicó a varias capturas reales, de 30 s a 5 min, de una red doméstica con una cámara Ezviz, una televisión LG, un MacBook y varios móviles Apple.

El resultado principal es que **la ventana de escucha decide más que las reglas**. Un dispositivo que se anuncia por mDNS queda identificado con confianza alta en un solo paquete (el MacBook, a los 9 s), pero otros tardan más de un minuto (la televisión, 93 s). Con ventanas de 30 s, el mismo MacBook recibió tres etiquetas distintas. La cámara no emitió nada más que ARP en ninguna captura, de modo que la escucha pasiva sin acceso al tráfico unicast no puede ver sus puertos: es lo que predecía la segunda hipótesis. Las capturas reales revelaron cuatro fallos del instrumento que las pruebas sintéticas no detectaban, el más importante contar las *preguntas* mDNS como si fueran anuncios. No se ha encontrado ninguna vulnerabilidad no publicada.

## 1. Objetivo de la investigación y cambios

El objetivo general es prevenir la exposición de dispositivos IoT (cámaras, televisores, altavoces) con una auditoría local y pasiva: saber qué hay en una red y qué enseña cada equipo sin alterar la red ni avisar a nadie. El caso de uso final es la auditoría autorizada en empresas, sin aviso al personal, donde enviar paquetes delataría al auditor.

**Pregunta.** ¿Cuántos paquetes, o cuántos segundos de escucha pasiva, bastan para identificar un dispositivo IoT y detectar que expone algo sensible, y qué tipo de señal aporta más?

**Hipótesis.**

1. **H1:** las señales de difusión (fabricante por OUI, DHCP, mDNS, SSDP) identifican el tipo de dispositivo en pocos paquetes.
2. **H2:** detectar una exposición (Telnet, RTSP, MQTT sin TLS) exige ver el tráfico unicast del dispositivo, que un portátil conectado a una red con switch o Wi-Fi no recibe.

### Cambios a lo largo del proceso

| Cambio | Motivo |
|---|---|
| «Qué tan rápido» se convirtió en paquetes y segundos hasta la primera etiqueta, hasta confianza media y alta, y hasta la primera alerta | La formulación original no era medible. El autor planteó la pregunta y las hipótesis; la IA las reformuló así para que se pudieran medir |
| De tres cámaras a una sola cámara real, más los equipos de la red de casa | Solo se disponía de una cámara; la comparación entre modelos quedó fuera |
| El punto de captura pasó a ser una variable (H2) | Un switch o el Wi-Fi ocultan el tráfico unicast, y eso ya es un resultado |
| Se descartó localizar el dispositivo por intensidad de señal | No responde a la pregunta; es el objetivo de Lumos. Lo propuso la IA y el autor lo aceptó |
| La ventana de escucha (30 s frente a 5 min) pasó a ser la variable principal | Las capturas cortas daban etiquetas distintas al mismo equipo. Empezó porque el autor no encontraba el MacBook en muchas ejecuciones (ARP y escucha) y sospechó que se escuchaba demasiado poco; el autor y la IA lo comprobaron juntos con una captura de 5 minutos, que dio etiquetas más certeras |
| De la red doméstica a la auditoría de empresa sin aviso | Justifica el enfoque pasivo: el ARP scan activo lo detecta un IDS |
| El triaje con IA (Hito 5) se dejó sin hacer | Era opcional; antes había que medir con dispositivos reales |

### Seguimiento del plan de la 2ª entrega

La 2ª entrega fijó un plan de cuatro semanas. Se cumplió la parte de medir con dispositivos reales y frente a Wireshark; no se cumplieron los experimentos que exigían más acceso o más tiempo.

| Previsto | Estado | Resultado o motivo |
|---|---|---|
| Guardar el `.pcap` de cada captura | Hecho | Opción `--save-pcap`; las capturas de casa se pueden volver a analizar |
| Medir paquetes y segundos hasta etiqueta, confianza y alerta | Hecho | Sección 4.3 |
| Comparar con Wireshark | Hecho | 156/156 en la red de la universidad; no con la cámara |
| Registrar modelo, firmware y fecha de la cámara | No hecho | La cámara no los anuncia por la red y no se llegaron a leer en la propia cámara antes de esta entrega |
| Capturar el arranque de la cámara tres veces (idea de Pyle) | No hecho | La cámara se detectó ya encendida (solo por ARP); no se llegó a capturar un arranque suyo |
| Capturar con el portátil como punto de acceso (contraste de H2) | No hecho | H2 solo se contrasta en lo observable (sección 6) |
| Verificar puertos con Nmap | No hecho | Sin tráfico unicast no hubo alertas que verificar |
| Quitar las señales una a una y calibrar pesos | No hecho | La comparación entre señales es cualitativa y los pesos siguen sin calibrar |
| Huella TCP del SYN (idea de Iliushin) | No hecho | Los SYN de los IoT hacia su nube son unicast y no llegan al portátil |
| Decidir si se hace el Hito 5 (triaje con IA) | Descartado | Era opcional; el tiempo se dedicó a las capturas reales |
| Memoria final, `AI_USAGE.md` y fusión en `main` | Hecho | Este paper y el repositorio |

Fuera del plan, las capturas reales obligaron a dos cambios: alargar la ventana de escucha a 5 minutos y corregir cómo se leen las preguntas mDNS (sección 5).

## 2. Estado del arte

La identificación pasiva de dispositivos IoT se ha estudiado desde dos lados: la investigación académica, que busca la máxima exactitud con aprendizaje automático y mucho tráfico, y las charlas técnicas, que enseñan qué revela cada protocolo. Las fuentes se eligieron por su cercanía a la pregunta y se consultaron en grabación, transcripción oficial o artículo. Las seis charlas se analizaron en detalle en la 1ª entrega («Análisis de investigaciones»); aquí se resume qué toma de cada una esta investigación.

| Trabajo | Qué hace | Qué toma de él esta investigación |
|---|---|---|
| Miettinen et al., *IoT Sentinel* (2017) | Tipo de dispositivo con ML sobre 23 características de los primeros paquetes de su conexión | La idea de que los primeros paquetes bastan; se descarta el ML porque exige un conjunto etiquetado que no existe aquí |
| Huang et al., *IoT Inspector* (2020) | Captura de tráfico de hogares reales a gran escala | Contraste: recoge datos, pero no clasifica ni evalúa exposición |
| Ahmed, Das y Zaffar, PETS 2022 | Identifica 188 dispositivos con más del 97 % de acierto y estudia cómo cae al cambiar tiempo, lugar y método de captura | El modelo de evaluación (exactitud, precisión, exhaustividad, F1) y la discusión de validez |
| Sharma et al., *Lumos*, USENIX Security 2022 | Identifica y localiza dispositivos ocultos (por ejemplo cámaras en un alojamiento) | Su forma de evaluar; la localización por señal se descartó |
| *K. Pyle, BLUEMONDAY Series*, DEF CON 29 IoT Village (2021) | Muestra que los dispositivos revelan más al registrarse por primera vez | Capturar el arranque y medir el tiempo hasta la etiqueta |
| A. Fried, SharkFest'24 US (2024) | Identificación pasiva con patrones de varias capas en Wireshark | Wireshark como referencia independiente |
| V. Iliushin, DEF CON 33 (2025), taller | Huellas TCP y TLS pasivas (p0f, JA3/JA4) con Scapy | Huella JA3 en el instrumento; la huella TCP quedó propuesta |
| C. Biswas, Mind The Gap, DEF CON 29 IoT Village (2021) | Por qué las empresas pierden la visibilidad de su IoT | Justificación del caso de auditoría en empresa |
| Nmap, arp-scan, Wireshark, Microsoft Defender for IoT | Descubrimiento activo, captura y solución comercial | Nmap y arp-scan son activos y los detecta un IDS; Defender es comercial y cerrado |

**Qué aporta esta investigación.** Los trabajos académicos miden la exactitud con capturas largas y modelos entrenados, y las herramientas habituales son activas. Este trabajo mide otra cosa: **cuánto hay que escuchar** sin enviar nada, con reglas legibles que el auditor puede explicar, y en qué casos la escucha pasiva no basta (el tráfico unicast). Además, documenta un error de interpretación que no aparece en las fuentes consultadas: tratar las preguntas mDNS de un equipo como si describieran al propio equipo.

## 3. Metodología

La investigación tuvo cuatro fases: construir el instrumento, validarlo con tráfico sintético, validarlo frente a Wireshark y medir con capturas reales. Cada fallo encontrado en una fase posterior volvió a la primera como corrección y como prueba automática que lo reproduce.

### 3.1 Instrumento

El escáner está en `programa/` (Python 3, Scapy 2.8.0) y funciona en cinco pasos:

1. **Descubrimiento (opcional y activo):** ARP scan de la subred con fabricante por OUI. En una auditoría sin aviso se usa `--sniff-only`, que no envía nada.
2. **Escucha pasiva:** agrupa por MAC de origen lo que cada equipo emite: DHCP (con huella de la opción 55), mDNS con TXT (modelo y firmware), SSDP, DNS, NTP, SNI y JA3 de TLS, IPv6 y WS-Discovery. Descarta la MAC propia y las que se pasen con `--ignore-mac`.
3. **Clasificación:** 15 reglas en `iot_scanner/rules.json`. Cada evidencia suma un peso (fuerte 3, media 2, débil 1) y la suma da la confianza: baja (1-2), media (3-4) o alta (5 o más).
4. **Exposición:** alertas por puertos sensibles vistos en respuestas SYN+ACK (Telnet, RTSP, MQTT sin TLS, UPnP IGD) y, con `--cve`, consulta del modelo anunciado en NVD y CISA KEV.
5. **Informe:** tabla, JSON, CSV y HTML, con `--anonymize` (HMAC con clave aleatoria) para poder enseñarlo.

### 3.2 Entorno y capturas

| Captura | Red | Duración | Para qué |
|---|---|---|---|
| Laboratorio sintético (`tests/lab_packets.py`) | Ninguna | — | Comprobar que cada regla se dispara; una prueba por dispositivo simulado |
| Universidad, 19-11-2026 | Wi-Fi compartida, 156 equipos | 22 s (Wireshark) y 30 s (escáner) | Validación frente a Wireshark |
| Casa, 9-11-2026, cuatro capturas | Red de casa (router, cámara Ezviz y equipos de la familia) | 30 s cada una | Primeras mediciones; ventana corta |
| Casa, 24-11-2026, `captura.pcap` | La misma | 30 s | Repetición tras los arreglos |
| Casa, 24-11-2026, `captura2.pcap` | La misma | 300 s | Ventana larga |

La cámara es la Ezviz que la familia usa para vigilar la casa, con permiso de su dueño, el padre del autor. Todos los equipos de la red de casa son de la familia. El portátil del autor (Windows 10) captura por Wi-Fi sin modo monitor ni punto de acceso propio, así que solo recibe difusión, multicast y su propio tráfico. Las capturas reales no se suben al repositorio porque contienen MAC, IP y nombres de personas.

### 3.3 Métricas

Para cada dispositivo se mide, recorriendo la captura en orden: el tiempo y el número de paquetes propios hasta la **primera etiqueta**, hasta **confianza media**, hasta **confianza alta** y hasta la **primera alerta**, y la etiqueta final. La validación frente a Wireshark compara el mismo fichero analizado por las dos herramientas, para que las diferencias sean del escáner y no de la captura.

### 3.4 Cómo reproducirlo

```bash
git clone https://github.com/donmmy/ProyectoIoT2026 && cd ProyectoIoT2026
python -m venv .venv && .venv/Scripts/activate    # Linux/Mac: source .venv/bin/activate
pip install -r programa/requirements-dev.txt
cd programa
python -m pytest -q                                   # 220 pruebas
python tiempo_deteccion.py                            # tiempos sobre el laboratorio sintético
python net_device_scanner.py --sniff-only -t 300 --save-pcap casa.pcap   # captura (administrador)
python net_device_scanner.py --pcap casa.pcap --ignore-mac <MAC del portátil> -o informe.json
```

Las capturas reales no se publican; con otra red los dispositivos y los tiempos cambiarán, pero el método es el mismo.

## 4. Resultados

### 4.1 Tráfico sintético

Con el laboratorio sintético, los seis dispositivos simulados quedan identificados con 1 o 2 paquetes propios, y las 15 reglas se disparan al menos una vez. La cámara simulada llega a confianza alta en su paquete 4 y da tres alertas (Telnet alta, RTSP y WS-Discovery bajas). Este resultado solo prueba que el código hace lo diseñado: el tráfico lo escribió el mismo asistente que las reglas y contiene justo lo que buscan.

### 4.2 Validación frente a Wireshark (19-11-2026)

| Comprobación | Wireshark (`tshark`) | Escáner |
|---|---|---|
| Dispositivos (MAC de origen unicast distintas) | 156 | 156 |
| Dispositivos con TXT de mDNS | 23 | 23, los mismos (modelo en 21) |
| SSDP | 192 mensajes, todos `M-SEARCH` | 0 tipos UPnP: buscar no es anunciarse |
| Tráfico TCP de los IoT | Ninguno: todo el TCP es portátil ↔ router | Ninguna alerta de puerto |

El escáner ve lo mismo que Wireshark. La última fila es la primera evidencia de H2: sin acceso al unicast no hay puertos que ver.

### 4.3 Capturas reales en casa

Tiempos medidos sobre `captura2.pcap` (300 s, 24-11-2026), con la versión final del escáner. «Paq.» son los paquetes propios del dispositivo hasta ese momento.

| Dispositivo (verdad) | Paquetes en 300 s | Primera etiqueta | Confianza media | Confianza alta | Etiqueta final |
|---|---|---|---|---|---|
| MacBook (192.168.1.39) | 151 | 9,1 s, paq. 1 | 9,1 s, paq. 1 | 9,1 s, paq. 1 | Dispositivo Apple, alta |
| Televisión LG (.38) | 207 | 8,9 s, paq. 6: **Apple****, baja** (errónea: pregunta por `_companion-link._tcp`) | 64,8 s, paq. 58 | 93,2 s, paq. 73 | Chromecast / Smart TV, alta |
| Router (.1) | 74 034 | 0 s, paq. 1 | 14,4 s | no llega | Router / gateway, media |
| Cámara Ezviz (.33) | 49, solo ARP | 9,5 s, paq. 1 | no llega | no llega | Cámara IP / NVR, baja |
| Móviles Apple (.37 y .41) | 11 y 31 | 54,9 y 62,7 s | no llega | no llega | Dispositivo Apple, baja |
| Tres equipos mudos (.34, .36, .42) | 5 a 8 | — | — | — | Sin identificar |

En la captura corta de ese mismo día (`captura.pcap`, 30 s), con la misma versión, solo quedan identificados el router y la cámara. El MacBook emitió 4 paquetes, ninguno con información propia, y queda sin identificar.

**El mismo equipo con distintas ventanas.** En las capturas de 30 s del 9 de noviembre, el MacBook salió como «UPnP / multimedia» (baja), como «Apple» (alta) y como «Altavoz» (baja), según qué señal llegara primero. Con la versión anterior al arreglo de mDNS, `captura2.pcap` lo etiquetaba como NAS.

**La cámara.** En las seis capturas de casa emite solo sondas y consultas ARP, unas cada 12 s, y nunca un paquete con información propia. Se identifica solo por el fabricante (Ezviz), con confianza baja, y no hay ninguna alerta.

**Exposición.** Ninguna captura real dio una alerta de puerto sensible. La búsqueda de CVE con `--cve` solo es posible para equipos que anuncian su modelo, como la televisión (65QNED81B6A); la cámara no lo anuncia.

## 5. Problemas y soluciones

Los cuatro primeros los encontró el tráfico real y ninguna prueba sintética: el mismo asistente escribió el código y el tráfico de prueba, así que compartían suposiciones. El autor pidió corregirlos; la IA diseñó e implementó las soluciones y el autor las comprobó con sus equipos. Cada corrección quedó como prueba automática, la mayoría en `tests/test_prueba_real.py`.

| Problema | Causa | Solución |
|---|---|---|
| El router aparecía con la IP de un servidor de internet | Un router reenvía el tráfico de internet con su propia MAC | La IP que da ARP manda; sin ARP, una privada gana a una pública |
| 7 portátiles salieron como «UPnP / multimedia» | La regla contaba a quien *busca* por SSDP (`M-SEARCH`) | Solo cuenta quien *sirve* UPnP |
| El MacBook salía como NAS o como altavoz | Se leían las preguntas mDNS (`_smb`, `_afpovertcp`, `_spotify-connect`) como si fueran servicios que anuncia | Solo cuentan las respuestas mDNS y los registros propios de las sondas; las preguntas, como pista débil y una sola vez |
| El portátil del autor aparecía como un dispositivo más al analizar un `.pcap` | En vivo se descarta su MAC, pero en un fichero no se sabe cuál es | Opción `--ignore-mac` |
| La cámara no emite nada más que ARP | Es el comportamiento del dispositivo; sus conexiones son unicast con la nube | Sin resolver: hace falta ver el unicast (punto de acceso propio o port mirroring) |
| En la universidad, un día no llegó ningún paquete mDNS | La Wi-Fi filtraba el multicast ese día | El resumen cuenta paquetes por protocolo y avisa si falta mDNS o SSDP |
| Solo una cámara, en vez de tres | Disponibilidad | Medir a fondo un dispositivo y repetir capturas, en vez de comparar modelos |
| Las semanas 7 y 8 se fueron en calidad de código | Era más fácil avanzar el código que el laboratorio | Congelar las funciones nuevas y tocar el código solo cuando un experimento lo exigía |
| La integración continua encontró una fuga de privacidad en Linux | Con `--anonymize`, el nombre del `.pcap` seguía en el informe | Corregido; la integración continua prueba Python 3.12 y 3.14 en Linux |

## 6. Discusión

### Qué significan los resultados

**H1 se cumple solo en parte.** Un equipo que se anuncia por mDNS se identifica en un solo paquete: el MacBook llegó a confianza alta con el primero, porque una respuesta mDNS trae a la vez el servicio y el modelo. Pero «pocos paquetes» no es «pocos segundos»: el anuncio llega cuando el equipo quiere, y la televisión tardó 93 s. La variable que decide es la ventana de escucha, no las reglas: con 30 s, el MacBook quedó sin identificar o mal etiquetado; con 300 s, bien.

**H2 se confirma en lo observable.** En las seis capturas de casa y en la de la universidad no se vio ni un paquete unicast de un IoT, y por eso no hubo ninguna alerta. La cámara, que es justo el equipo cuya exposición interesa, solo se dejó ver por ARP. Con una conexión Wi-Fi normal la escucha pasiva puede hacer inventario, pero no auditar la exposición. No se ha probado lo contrario: que con el unicast visible aparezcan las alertas.

**Qué señal aporta más.** En las capturas reales, mDNS identificó a todos los equipos Apple y a la televisión. El fabricante por OUI identificó a la cámara, pero no sirve con MAC aleatorias, que usaban casi todos los móviles y portátiles. SSDP solo identificó un equipo más, con confianza baja. No se llegó a quitar cada señal una a una, como preveía la 2ª entrega, así que esta comparación es cualitativa.

**Las preguntas también dicen algo, pero poco.** Usarlas como pista débil recuperó a los dos móviles Apple, que solo preguntaban, pero etiquetó a la televisión LG como Apple durante 56 s, hasta que llegó su anuncio de Chromecast, porque también habla protocolos de Apple. Por eso esa pista se queda en confianza baja.

### Limitaciones

- **Pocos dispositivos y una sola red doméstica.** Diez equipos y una cámara no permiten calcular una exactitud con sentido. La herramienta `evaluate.py` está lista, pero no se ha aplicado con una verdad completa.
- **Pesos sin calibrar.** Los pesos y los umbrales los propuso la IA y los aprobó el autor; no salen de datos.
- **Sin el unicast.** No se llegó a capturar con el portátil como punto de acceso, que era el contraste directo de H2.
- **Una ventana larga.** Solo hay una captura de 5 minutos; los tiempos de un dispositivo pueden variar mucho entre capturas.
- **Verdad conocida por el autor.** Qué equipo es cada IP lo sabe el autor de su casa; tres equipos mudos siguen sin saberse.

### Validez

La validez interna es buena para el instrumento: 220 pruebas, la comparación 156/156 con Wireshark y que cada fallo real tenga su prueba. La validez externa es baja: los tiempos son de una red concreta y de equipos concretos, y no deben generalizarse. Lo que sí se puede generalizar es cualitativo: la ventana manda, una etiqueta de confianza baja no es fiable, y sin unicast no se ve la exposición.

## 7. Conclusiones y trabajo futuro

1. **Escuchar sin enviar nada basta para hacer inventario, no para auditar.** En 5 minutos se identificaron 7 de 10 equipos de la red de casa sin enviar un solo paquete, pero no se pudo ver ningún puerto de la cámara.
2. **El tiempo de escucha importa más que el número de paquetes.** Un anuncio mDNS identifica en un paquete, pero puede tardar más de un minuto en llegar. Treinta segundos son pocos; cinco minutos dieron etiquetas correctas para todos los equipos que se anunciaron.
3. **Una etiqueta de confianza baja es una hipótesis, no un resultado.** Las tres etiquetas erróneas documentadas (UPnP, altavoz, Apple para la televisión) tenían confianza baja.
4. **Hay que distinguir qué dice un equipo de sí mismo y qué pregunta por otros.** Confundir preguntas mDNS con anuncios fue el error que más etiquetas falsas produjo.
5. **El tráfico real es la única validación independiente** de un código escrito con IA: encontró cuatro fallos que las pruebas sintéticas no veían.

**Impacto.** Para un auditor que entra sin avisar en una empresa, el resultado es práctico: dejar el portátil escuchando unos minutos con `--sniff-only` da un inventario aproximado sin que un IDS lo note, y la herramienta dice con qué confianza y por qué. También marca el límite: para ver la exposición hay que pasar a una fase autorizada con acceso al tráfico unicast.

### Trabajo futuro

- Capturar con el portátil como punto de acceso, o con port mirroring, para contrastar H2 con el unicast de la cámara.
- Repetir capturas largas en más redes y calcular exactitud, precisión y F1 con `evaluate.py` para calibrar pesos y umbrales.
- Usar la combinación de preguntas mDNS de un equipo como huella de su sistema operativo.
- Medir la ventana mínima con varias duraciones (30, 60, 120 y 300 s) sobre la misma red.
- Triaje asistido por IA sobre informes anonimizados (Hito 5, no realizado).

### Divulgación de vulnerabilidades

La investigación no ha encontrado ninguna vulnerabilidad nueva ni no publicada, así que no hay ningún proceso de divulgación coordinada en curso. La búsqueda de CVE solo consulta vulnerabilidades ya públicas en NVD y CISA KEV.

## 8. Uso de IA

La herramienta no usa ningún modelo de IA al ejecutarse: clasifica con reglas legibles y funciona sin conexión (salvo la búsqueda opcional de CVE en NVD). La IA se usó en el desarrollo y en la redacción.

### Herramientas

| Herramienta | Para qué se usó |
|---|---|
| Claude (Claude Code), como agente | Escribir el código, las pruebas y la documentación; analizar las capturas reales; redactar las memorias, el guion y las diapositivas |
| Qwen y Kiro | Proponer listas de mejoras de seguridad y privacidad; el autor eligió cuáles se hacían |

### Qué se hizo con IA y qué sin ella

| Sin IA (autor) | Con IA |
|---|---|
| La motivación y el alcance | El código del escáner, las 15 reglas y sus pesos |
| La pregunta y las hipótesis | Su reformulación, para que se midieran en paquetes y segundos |
| Elegir qué se hace en cada paso y aprobar cada cambio | Las 220 pruebas y el tráfico sintético |
| Montar la red, capturar y conocer qué equipo es cada uno | La medición de tiempos sobre las capturas |
| Detectar que el MacBook estaba apagado y corregir suposiciones de la IA | La primera interpretación de las capturas |
| Reformular el caso de uso hacia la auditoría sin aviso | La redacción de toda la documentación: memorias, este paper, README y documentos técnicos |
| Ver las seis charlas y editar el análisis: quedarse solo con lo que entendió y comprobó en los vídeos, y borrar lo dudoso (1ª entrega) | El primer resumen de las charlas, a partir de resúmenes de internet |
| La exposición oral y su defensa | El guion y las diapositivas, como borrador |

### Verificación aplicada

- **Pruebas automáticas** con `pytest`, `flake8`, `bandit` y cobertura mínima del 85 % en GitHub Actions, en cada cambio.
- **Pruebas de regresión:** cada fallo encontrado con tráfico real tiene una prueba que lo reproduce y que falla con el código anterior.
- **Referencia independiente:** Wireshark sobre la misma captura (156/156).
- **Conocimiento del autor:** las etiquetas se contrastan con qué es cada equipo de casa. Así se detectaron dos errores de interpretación de la IA: suponer qué dispositivo era la televisión en un informe anonimizado y afirmar que el MacBook compartía archivos, cuando solo los buscaba.
- **Revisión del código hito a hito**, explicada en `docs/programa_codigos.md`. El primer prototipo se aceptó casi sin revisar y se revisó después.
- **Cifras de este paper:** los tiempos se recalcularon con un script sobre las capturas antes de escribirlos.

**Límite principal.** La IA escribió el código y su tráfico de prueba, así que las pruebas sintéticas comparten sus suposiciones. Solo el tráfico real y Wireshark son independientes de ella.

### Registro de uso

Adjunto en el repositorio: `docs/AI_USAGE.md` (29 entradas con fecha, asistente, parte del trabajo y prompt) y `docs/AGENT.md` (decisiones y sesiones). Los commits hechos con IA llevan la línea `Co-Authored-By`.

## Referencias

1. M. Miettinen, S. Marchal, I. Hafeez, N. Asokan, A.-R. Sadeghi y S. Tarkoma. *IoT Sentinel: Automated Device-Type Identification for Security Enforcement in IoT*. IEEE ICDCS, 2017.
2. D. Y. Huang, N. Apthorpe, F. Li, G. Acar y N. Feamster. *IoT Inspector: Crowdsourcing Labeled Network Traffic from Smart Home Devices at Scale*. Proc. ACM IMWUT, 2020.
3. D. Ahmed, A. Das y F. Zaffar. *Analyzing the Feasibility and Generalizability of Fingerprinting Internet of Things Devices*. PETS, 2022.
4. R. Sharma, E. Soltanaghaei, A. Rowe y V. Sekar. *Lumos: Identifying and Localizing Diverse Hidden IoT Devices in an Unfamiliar Environment*. USENIX Security, 2022.
5. *K. Pyle. BLUEMONDAY Series: Exploitation and Mapping of Vulnerable Devices at Scale*. DEF CON 29 IoT Village, 2021.
6. *C. Biswas. Mind The Gap: Managing Insecurity In Enterprise IoT. DEF CON 29 IoT Village*, 2021.
7. *A. Fried. Passive Fingerprinting Methods for IoT Profiling. SharkFest'24 US*, 2024.
8. *V. Iliushin. Deep-dive into modern network fingerprinting (taller)*. DEF CON 33, 2025.
9. S. Cheshire y M. Krochmal. *Multicast DNS* (RFC 6762) y *DNS-Based Service Discovery* (RFC 6763). IETF, 2013.
10. NIST National Vulnerability Database (API 2.0) y CISA Known Exploited Vulnerabilities Catalog.
11. Repositorio del trabajo: https://github.com/donmmy/ProyectoIoT2026 (código, pruebas, `docs/AI_USAGE.md` y `docs/programa_codigos.md`).
