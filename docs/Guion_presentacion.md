# Guion de la presentación: ¿Cuánto hay que escuchar?

Oscar Jiang Lin · 2026-12-15

Unos 16 min y 20 diapositivas. El tiempo de cada una va entre paréntesis, calculado a unas 140 palabras por minuto, un ritmo tranquilo. Si te quedas por debajo de 15 min, alarga la demo hasta 3 o 4 min; si vas justo, acórtala o pon el vídeo.

Cómo leerlo: cada frase va en su propia línea. Las líneas naranjas que empiezan por «Señala» dicen qué tocar o mirar en la diapositiva justo antes de decir las frases que van debajo.

## Pregunta (3 min 15 s)

### Diapositiva 1 · Portada (15 s)

**Señala:** el título, «¿Cuánto hay que escuchar?»
- Hola, soy Oscar Jiang.
- Mi trabajo responde a una pregunta: cuánto hay que escuchar una red, sin enviar nada, para saber qué dispositivos IoT hay y si exponen algo.
- Está pensado para auditorías de empresa sin aviso.

### Diapositiva 2 · El problema (45 s)

- Primero, por qué pasivo.
- Una cámara, una televisión o un altavoz en una empresa suelen estar fuera del inventario, y eso es justo lo que se expone.

**Señala:** la tarjeta de la izquierda, «Lo habitual: herramientas activas»
- Las herramientas habituales, como Nmap o arp-scan, son activas: preguntan a cada dirección, y eso lo ve un IDS o el propio personal, y además puede alterar equipos frágiles.
- En una auditoría sin aviso eso delata al auditor.

**Señala:** la tarjeta naranja, «Mi enfoque: solo escuchar»
- Mi enfoque es dejar el portátil escuchando, sin enviar nada, y aprovechar que cada equipo cuenta quién es cuando se anuncia en la red.

**Señala:** la frase de abajo, sobre la autorización
- Sin aviso al personal, pero siempre con autorización por escrito de la dirección.

### Diapositiva 3 · La investigación (40 s)

**Señala:** la pregunta grande del título
- La pregunta concreta es cuántos paquetes, o cuántos segundos de escucha pasiva, bastan para identificar un dispositivo IoT y ver si expone algo sensible, y qué señal aporta más.
- Partí de dos hipótesis.

**Señala:** la tarjeta H1
- H1: lo que los equipos anuncian por difusión, el fabricante, DHCP, mDNS o SSDP, basta para identificar el tipo en pocos paquetes.

**Señala:** la tarjeta naranja, H2
- H2: para ver una exposición, como un Telnet abierto o un RTSP, hace falta el tráfico unicast del dispositivo, y un portátil conectado por Wi-Fi o a un switch no lo recibe.
- Las dos se miden en paquetes y en segundos.

### Diapositiva 4 · Estado del arte (40 s)

- ¿Qué hay hecho?

**Señala:** las filas de IoT Sentinel y PETS 2022
- Los trabajos académicos, como IoT Sentinel o el de PETS 2022, identifican con aprendizaje automático y más del 97 % de acierto, pero con capturas largas y un conjunto etiquetado.

**Señala:** la fila de Lumos
- Lumos encuentra cámaras ocultas, pero su parte de localización no responde a mi pregunta.

**Señala:** las filas de Pyle, Fried e Iliushin, una a una
- De las charlas tomo ideas concretas: Pyle, que los equipos revelan más al arrancar; Fried, usar Wireshark como referencia; Iliushin, la huella TLS JA3.

**Señala:** la última fila, resaltada: «Este trabajo»
- Lo que no encontré es cuánto hay que escuchar sin enviar nada, con reglas que un auditor pueda explicar.
- Eso es lo que aporto.

### Diapositiva 5 · Cómo cambió la investigación (55 s)

- La pregunta cambió por el camino.

**Señala:** la columna izquierda, «Cambios», viñeta a viñeta
- Al principio era «qué tan rápido», que no se puede medir; la convertí en paquetes y segundos hasta la primera etiqueta, hasta confianza media y alta y hasta la primera alerta.
- Quería tres cámaras y tuve una.
- El punto de captura pasó a ser una variable, y la ventana de escucha se volvió la variable principal cuando vi que capturas cortas daban etiquetas distintas al mismo equipo.

**Señala:** la columna derecha, «Hecho»
- Del plan de la segunda entrega cumplí lo de medir con equipos reales y frente a Wireshark.

**Señala:** «No hecho»
- No hice lo que exigía más acceso o tiempo: capturar con el portátil como punto de acceso, verificar con Nmap, capturar el arranque de la cámara y calibrar los pesos.

**Señala:** «Descartado»
- El triaje con IA era opcional y lo descarté.

## Instrumento (3 min 5 s)

### Diapositiva 6 · Cómo funciona (40 s)

- El instrumento es un escáner en Python con Scapy, y funciona en cinco pasos.

**Señala:** la caja 1, Captura
- Captura: escucha en vivo o lee un pcap guardado.

**Señala:** la caja 2, Sniffer
- El sniffer agrupa por MAC lo que cada equipo cuenta de sí mismo.

**Señala:** la caja 3, Reglas (resaltada)
- Las reglas suman puntos por cada evidencia.

**Señala:** la caja 4, Informe
- El informe añade alertas, nivel de riesgo y CVE.

**Señala:** la caja 5, Salidas
- Y las salidas: tabla, interfaz gráfica, JSON, CSV y gráficas.

**Señala:** la frase de abajo, «Modo solo escucha»
- Tiene un descubrimiento ARP activo opcional, pero en una auditoría sin aviso se usa el modo solo escucha, que no envía ni un paquete.
- Para enseñar informes hay una opción que anonimiza MAC, IP y nombres.

### Diapositiva 7 · Qué escucha el sniffer (50 s)

- El sniffer agrupa por MAC de origen todo lo que emite cada equipo.

**Señala:** la tarjeta ARP
- ARP da la MAC y la IP, y con los tres primeros bytes de la MAC, el fabricante.

**Señala:** la tarjeta DHCP
- DHCP da el nombre y una huella con la lista de opciones que pide.

**Señala:** la tarjeta naranja, mDNS
- mDNS es la más rica: un equipo anuncia sus servicios y en el TXT a veces su modelo y firmware.

**Señala:** la tarjeta SSDP
- SSDP dice el tipo UPnP, pero solo si el equipo lo sirve.

**Señala:** la tarjeta DNS y TLS
- DNS y TLS dan los dominios de su nube y la huella JA3.

**Señala:** la última tarjeta, SYN+ACK
- Y los SYN+ACK dicen qué puertos sirve, que es lo que necesito para las alertas.
- Descarta la MAC del propio portátil.

### Diapositiva 8 · Cada evidencia suma puntos (45 s)

- Las reglas están en un JSON que el auditor puede leer y editar: quince tipos de dispositivo.

**Señala:** las filas de la tabla: Fuerte, Media y Débil
- Cada evidencia pesa tres si es fuerte, como un modelo anunciado o el dominio de su nube; dos si es media, como la palabra «tv» en el nombre; y uno si es débil, como el fabricante o una pregunta mDNS.

**Señala:** las píldoras baja, media y alta
- La suma da la confianza: uno o dos, baja; tres o cuatro, media; cinco o más, alta.
- Así cada etiqueta lleva sus evidencias.

**Señala:** la línea de abajo (alertas y CVE)
- Para la exposición, si veo un puerto sensible servido salta una alerta, y con la opción de CVE consulto el modelo en NVD y en el catálogo KEV de CISA.

### Diapositiva 9 · Metodología (50 s)

- La metodología tuvo cuatro fases: construir el instrumento, probarlo con tráfico sintético, validarlo frente a Wireshark y medir con capturas reales.
- Cada fallo real volvió como corrección y como prueba automática.

**Señala:** la tabla, de arriba abajo, hasta la fila resaltada de 300 s
- Las capturas: el laboratorio sintético, una Wi-Fi compartida de la universidad con 156 equipos, cinco capturas de 30 segundos en casa y una de 5 minutos.
- En casa están el router, la cámara Ezviz de mi familia, con permiso, una televisión LG, un MacBook y varios móviles.

**Señala:** la frase de abajo, «Métricas por equipo»
- Para cada equipo mido paquetes y segundos hasta la primera etiqueta, hasta confianza media y alta, y hasta la primera alerta.
- Capturo con un portátil Windows por Wi-Fi sin modo monitor, así que solo recibo difusión, multicast y mi propio tráfico.

## Resultados (3 min)

### Diapositiva 10 · Validación (45 s)

- Primero validé el instrumento.
- Con tráfico sintético, los seis equipos simulados se identifican con uno o dos paquetes y las quince reglas se disparan; pero eso solo prueba que el código hace lo diseñado, porque la IA escribió las reglas y el tráfico.

**Señala:** el número grande, 156 / 156
- La validación independiente es Wireshark: analicé el mismo fichero de una Wi-Fi de la universidad con las dos herramientas y coinciden los 156 dispositivos, y los 23 que mandan TXT de mDNS.

**Señala:** la viñeta de SSDP
- SSDP tenía 192 mensajes, todos búsquedas: buscar no es anunciarse.

**Señala:** la última viñeta, en negrita
- Y todo el TCP era entre mi portátil y el router: ni un paquete unicast de un IoT.
- Es la primera evidencia de H2.

### Diapositiva 11 · Tiempos (50 s)

- Este es el resultado principal: cinco minutos de escucha en casa.

**Señala:** la barra del MacBook
- El MacBook llega a confianza alta con un solo paquete, a los 9 segundos, porque una respuesta mDNS trae a la vez el servicio y el modelo.

**Señala:** la barra de la Televisión LG
- La televisión LG tarda 93 segundos, porque no se anuncia antes.

**Señala:** la barra gris de los móviles
- Los móviles Apple solo preguntan, y se quedan en confianza baja hacia el minuto.

**Señala:** las barras vacías de la cámara y los equipos mudos
- La cámara solo emite ARP, y tres equipos no dicen nada útil.

**Señala:** la frase de abajo
- En total, siete de diez identificados sin enviar un paquete.
- Y en la captura de 30 segundos de ese mismo día solo salían el router y la cámara.
- H1 se cumple en paquetes, no en segundos: la ventana de escucha decide más que las reglas.

### Diapositiva 12 · Mismo equipo, distintas ventanas (40 s)

- Este es el resultado que más me sorprendió.

**Señala:** las tres tarjetas, de izquierda a derecha
- En las cuatro capturas de 30 segundos del 9 de noviembre, el mismo MacBook salió como UPnP multimedia, como Apple con confianza alta y como altavoz, según qué señal llegara primero.

**Señala:** las dos que tienen la etiqueta «baja»
- Las dos erróneas venían de cosas que el Mac buscaba, no de lo que es.
- Y la televisión LG estuvo 56 segundos etiquetada como Apple, porque pregunta por un servicio de Apple, hasta que llegó su anuncio de Chromecast.

**Señala:** la frase en negrita de abajo
- Lo importante: todas las etiquetas erróneas tenían confianza baja.
- Por eso una confianza baja es una hipótesis, no un resultado.

### Diapositiva 13 · La cámara (45 s)

**Señala:** el número grande, 6 / 6
- La cámara es el equipo que más interesa y el que menos dice: en las seis capturas de casa solo emite ARP, una cada 12 segundos más o menos.

**Señala:** la primera viñeta (Ezviz)
- La identifico solo por el fabricante, Ezviz, que es evidencia débil, así que la confianza es baja.
- No veo ningún puerto ni hay alertas, y tampoco anuncia su modelo, así que no puedo buscar sus CVE; la televisión sí lo anuncia.

**Señala:** la tercera viñeta (unicast)
- Su tráfico real va a su nube, por unicast, y por Wi-Fi no llega al portátil.

**Señala:** la última viñeta
- H2 se confirma en lo observable: escuchando por Wi-Fi hago inventario, pero no veo la exposición.

## Discusión (2 min 30 s)

### Diapositiva 14 · Problemas y soluciones (50 s)

- Las capturas reales encontraron cuatro fallos que las pruebas sintéticas no veían.

**Señala:** la fila del router
- El router aparecía con la IP de un servidor de internet, porque reenvía ese tráfico con su MAC: ahora manda la IP de ARP.

**Señala:** la fila de los portátiles como «UPnP»
- Siete portátiles salían como UPnP porque contaba a quien busca por SSDP, no a quien sirve.

**Señala:** la fila resaltada, MacBook como NAS o altavoz
- El más importante: leía las preguntas mDNS del Mac como si fueran servicios que anuncia, y por eso salía como NAS o altavoz.

**Señala:** la última fila
- Y mi propio portátil aparecía al analizar un pcap, de ahí la opción ignore-mac.
- ¿Por qué no lo vieron las pruebas?

**Señala:** la frase de abajo
- Porque la IA escribió el código y también el tráfico de prueba, y compartían las mismas suposiciones.
- Cada fallo tiene ahora su prueba de regresión.

### Diapositiva 15 · Discusión (50 s)

- Pongo todo junto.

**Señala:** la tarjeta H1
- H1 se cumple en parte: en paquetes sí, uno basta si es un anuncio mDNS, pero el anuncio llega cuando el equipo quiere; la televisión tardó 93 segundos.

**Señala:** la tarjeta naranja, H2
- H2 se confirma en lo observable: en siete capturas no vi ni un paquete unicast de un IoT, y no hubo alertas.
- Pero ojo, no he probado lo contrario, que con el unicast visible aparezcan.

**Señala:** la frase de abajo, «Señal más útil»
- ¿Qué señal aporta más?
- mDNS identificó a todos los Apple y a la televisión.
- El fabricante identificó a la cámara, pero no sirve con MAC aleatorias, que usan casi todos los móviles.
- SSDP solo aportó un equipo más.
- Esta comparación es cualitativa: no llegué a quitar las señales una a una.

### Diapositiva 16 · Limitaciones y validez (50 s)

- Limitaciones.

**Señala:** la columna «Limitaciones», viñeta a viñeta
- Diez equipos y una red no permiten calcular una exactitud con sentido; la herramienta evaluate.py está lista, pero sin una verdad completa no la he aplicado.
- Los pesos no están calibrados: los propuso la IA y los aprobé yo.
- No capturé el unicast, que era el contraste directo de H2.
- Hay una sola captura larga, y tres equipos que no hablaron.

**Señala:** la columna «Validez»
- Por eso, la validez interna del instrumento es buena: 220 pruebas, 156 de 156 con Wireshark y una prueba por cada fallo real.
- La externa es baja: mis tiempos no se generalizan.

**Señala:** la última viñeta, «Generalizable»
- Lo que sí se generaliza es cualitativo: la ventana manda, la confianza baja no es fiable y sin unicast no se ve la exposición.

## Demostración (2 min 30 s)

### Diapositiva 17 · Demo (2 min 30 s)

**Paso 1 (15 s):** abre abrir_interfaz.bat, que pide permisos de administrador. En Linux: sudo .venv/bin/python gui.py.
- Es la misma herramienta con interfaz gráfica.
- Por debajo usa el mismo código que la línea de comandos.

**Paso 2 (60 s, lo que dura la escucha):** elige Solo escucha, 60 s, y pulsa Iniciar. Mientras corre, señala el resumen por protocolo.
- Ahora está escuchando sin enviar nada.
- Aquí cuenta cuántos paquetes llegan de cada protocolo.
- Si no llega nada de mDNS o SSDP, avisa.
- Me pasó un día en la universidad, con una Wi-Fi que filtraba el multicast.

**Paso 3 (45 s):** señala la tabla, selecciona un dispositivo y abre sus evidencias. Después señala uno de confianza baja.
- Cada etiqueta dice de dónde sale y cuánto pesa cada evidencia.
- Aquí se ve por qué tiene confianza alta o baja.
- Este, de confianza baja, es una hipótesis, no un resultado.

**Paso 4 (30 s):** pulsa Ver gráficas y, si da tiempo, enseña un informe con un CVE (la televisión anuncia su modelo, 65QNED81B6A).
- La búsqueda solo envía el modelo, nunca MAC ni IP.

**Plan B:** pon el vídeo grabado. Si tampoco va, abre ejemplos/ejemplo_lab.pcap en el modo .pcap y haz los pasos 3 y 4.

## IA y conclusiones (1 min 50 s)

### Diapositiva 18 · IA (50 s)

- Sobre la IA.

**Señala:** la tarjeta de la izquierda, «En la herramienta»
- La herramienta no usa ningún modelo: son reglas legibles, y funciona sin conexión salvo la búsqueda opcional de CVE, que envía modelos y fabricantes, nunca MAC, IP ni nombres.

**Señala:** la tarjeta de la derecha, «En el desarrollo»
- En el desarrollo sí usé IA: Claude Code como agente para el código, las 220 pruebas y la documentación, y Qwen y Kiro para proponer mejoras.
- Yo decidía y revisaba: la pregunta, la red, las capturas y qué equipo es cada uno.
- Y corregí a la IA dos veces: supuso qué equipo era la televisión y afirmó que el Mac compartía archivos cuando solo los buscaba.

**Señala:** la última viñeta, «Verificación»
- Lo verifiqué con pruebas, integración continua, Wireshark y mi conocimiento de la red.
- Todo está en AI_USAGE.md.

### Diapositiva 19 · Conclusiones (55 s)

- Para terminar.

**Señala:** la primera viñeta
- Escuchar basta para el inventario, no para la exposición.

**Señala:** la segunda viñeta
- El tiempo de escucha importa más que los paquetes: treinta segundos son pocos, cinco minutos dieron etiquetas correctas.

**Señala:** la tercera viñeta
- Una etiqueta de confianza baja es una hipótesis.

**Señala:** la cuarta viñeta
- Hay que distinguir lo que un equipo dice de sí mismo de lo que pregunta.

**Señala:** nada; esto no está en pantalla, mira al público
- Y el tráfico real es la única validación independiente de un código escrito con IA.
- Para un auditor, el impacto es práctico: dejar el portátil escuchando unos minutos da un inventario sin que un IDS lo note, y marca el límite: para ver la exposición hace falta una fase con acceso al unicast.

**Señala:** la última viñeta, «Futuro»
- Como trabajo futuro: el portátil como punto de acceso, más redes y calibrar con evaluate.py.

**Señala:** la frase de abajo
- No he encontrado vulnerabilidades nuevas, así que no hay divulgación en curso.

### Diapositiva 20 · Gracias (5 s)

**Señala:** el enlace del repositorio
- Gracias, ¿alguna pregunta?

## Preguntas que pueden caer

### Enfoque y ética

- **¿Por qué pasivo?** Para no alertar al IDS ni al personal ni alterar la red durante la auditoría. Además, funciona sobre una captura guardada, que se puede volver a analizar.
- **¿No es ilegal escuchar el tráfico?** Sin autorización, sí. Con autorización por escrito y un alcance definido (redes y fechas), es una auditoría. En una auditoría sin aviso lo que no se sabe es el personal; la dirección sí lo autoriza.
- **¿Y la privacidad de los datos capturados?** Las capturas reales no están en el repositorio porque tienen MAC, IP y nombres. Para enseñar informes está `--anonymize`, que sustituye esos datos con un HMAC de clave aleatoria. La búsqueda de CVE solo envía modelos y fabricantes.
- **¿Por qué no usar Nmap directamente?** Nmap es activo: pregunta a cada IP y lo ve un IDS. Lo tenía previsto para verificar puertos después, pero sin tráfico unicast no hubo ninguna alerta que verificar.
- **¿Qué es «sin aviso»?** Que el personal no sabe cuándo se audita; la dirección lo autoriza por escrito. Así se ve la red tal como está de verdad.

### Instrumento

- **¿Cómo se calcula la confianza?** Cada evidencia pesa 3 si es fuerte, 2 si es media y 1 si es débil. Una suma de 1 o 2 da confianza baja, de 3 o 4 media y de 5 o más alta.
- **¿De dónde salen los pesos?** Los propuso la IA y los aprobé yo; no están calibrados con datos. Es una limitación y está en el trabajo futuro, con `evaluate.py`, que calcula exactitud, precisión, exhaustividad y F1 si se le da la verdad de cada equipo.
- **¿Por qué el fabricante es evidencia débil?** Un fabricante como Espressif o TP-Link hace muchos tipos de equipo, y los móviles y portátiles usan MAC aleatorias, que no tienen fabricante.
- **¿Qué es la huella DHCP?** La lista de opciones que un equipo pide al router (opción 55). Cada sistema operativo la pide en un orden propio, así que distingue, por ejemplo, un Android de un Windows.
- **¿Qué es JA3?** Un resumen de cómo un cliente abre una conexión TLS (versión, cifrados, extensiones). Identifica la biblioteca o la aplicación, aunque el tráfico vaya cifrado.
- **¿Por qué agrupar por MAC y no por IP?** La IP cambia con DHCP y un equipo puede tener varias (IPv4 e IPv6); la MAC es lo que se ve en la red local. El problema es el router, que reenvía tráfico de internet con su MAC: por eso la IP de ARP manda.
- **¿Qué pasa con MAC aleatorias?** El mismo equipo puede salir con otra MAC en cada red o cada cierto tiempo. Dentro de una captura de minutos no suele cambiar, pero el fabricante se pierde.
- **¿Cómo funcionan las alertas?** Si se ve un SYN+ACK desde un puerto sensible, el equipo sirve ese servicio y salta una alerta con su riesgo: Telnet (23) alta, MQTT sin TLS (1883) media, RTSP (554) baja. Un router que anuncia UPnP IGD por SSDP da una alerta media, porque cualquier equipo de la red puede abrirle puertos.
- **¿Qué son las 220 pruebas?** Pruebas con `pytest` de cada regla, del parser de cada protocolo, de los informes y de cada fallo encontrado con tráfico real. Pasan en GitHub Actions con `flake8`, `bandit` y una cobertura mínima del 85 %.

### Resultados

- **¿Cómo sabes que acierta?** Comparé con Wireshark sobre la misma captura (156 de 156) y contrasté las etiquetas con los equipos de mi casa, que conozco. No he calculado una exactitud: con diez equipos no tendría sentido.
- **¿Por qué la cámara no da nada?** Solo habla con su nube, por unicast, y por Wi-Fi ese tráfico no llega al portátil. Para verlo hace falta que el portátil sea el punto de acceso o un switch con port mirroring.
- **¿Por qué la televisión salió como Apple?** Pregunta por un servicio de Apple (`_companion-link._tcp`), porque es compatible con AirPlay. Esa pregunta es evidencia débil, así que salió con confianza baja, y a los 93 s su anuncio de Chromecast la corrigió.
- **¿Qué son los tres equipos mudos?** Emitieron entre 5 y 8 paquetes sin información propia. No sé qué son: es una limitación de conocer la verdad solo por mi casa.
- **¿Por qué tardó tanto la televisión?** Los equipos se anuncian cuando se encienden, cuando cambia algo o cada cierto tiempo, no cuando el auditor quiere. Por eso la ventana importa más que el número de paquetes.
- **¿Cuánto hay que escuchar, entonces?** En mi red, 5 minutos identificaron bien a todos los que se anunciaron, y 30 s no bastaron. Medir la ventana mínima con 30, 60, 120 y 300 s en la misma red es trabajo futuro. La idea salió de que muchas veces no encontraba el MacBook al ejecutar el programa con ARP y escucha; pensé que escuchaba demasiado poco, y con la IA lo comprobamos con una captura de 5 minutos.
- **¿Son generalizables los tiempos?** No: son de una red y unos equipos concretos. Lo generalizable es cualitativo: la ventana manda, la confianza baja no es fiable y sin unicast no se ve la exposición.
- **¿Has encontrado alguna vulnerabilidad?** No. La búsqueda de CVE solo consulta vulnerabilidades ya públicas en NVD y CISA KEV.
- **¿Por qué no buscaste los CVE de la cámara?** No anuncia su modelo por la red, y no llegué a leerlo en la propia cámara. La televisión sí lo anuncia (65QNED81B6A).

### Método y planificación

- **¿Por qué no aprendizaje automático?** Exige un conjunto de datos etiquetado que no tengo, y el auditor no podría explicar por qué sale una etiqueta. Con reglas, cada etiqueta lleva sus evidencias.
- **¿Qué no cumpliste del plan y por qué?** Capturar con el portátil como punto de acceso, verificar con Nmap, capturar el arranque de la cámara y calibrar los pesos. Exigían más acceso o más tiempo; las semanas 7 y 8 se fueron en calidad de código, y lo corregí congelando funciones nuevas.
- **¿Qué harías con más tiempo?** Capturar con el portátil como punto de acceso para contrastar H2 con el unicast de la cámara, más redes para calibrar con `evaluate.py` y usar las preguntas mDNS como huella del sistema operativo.
- **¿Cómo se reproduce?** Clonar el repositorio, instalar `requirements-dev.txt`, `python -m pytest -q` y analizar un `.pcap` con `net_device_scanner.py --pcap fichero --ignore-mac <MAC del portátil>`. Con otra red cambian los equipos y los tiempos, pero el método es el mismo.

### IA

- **¿Qué hiciste tú y qué la IA?** Yo: la pregunta y las hipótesis (la IA las reformuló para que se pudieran medir), el alcance, la red, las capturas, saber qué equipo es cada uno, decidir y aprobar cada cambio, y la exposición. La IA: el código, las reglas, las pruebas, la primera interpretación de las capturas, las soluciones a los fallos que encontró el tráfico real, la idea de descartar la localización por señal y la redacción de toda la documentación: memorias, paper, diapositivas y este guion, que yo revisé.
- **¿Cómo sabes que el código de la IA es correcto?** Por lo que es independiente de ella: el tráfico real, Wireshark y mi conocimiento de la red. Las pruebas sintéticas no bastan porque la IA escribió también el tráfico de prueba.
- **¿Dónde se equivocó la IA?** Supuso qué equipo era la televisión en un informe anonimizado y afirmó que el MacBook compartía archivos cuando solo los buscaba. Los dos los detecté yo.
- **¿Las charlas las analizaste tú o la IA?** La IA hizo un primer resumen a partir de resúmenes de internet. Yo vi los vídeos y lo edité: dejé lo que entendí y estaba en las charlas, y borré lo que no entendía o recordaba vagamente. Por eso en la presentación solo cito tres ideas: Pyle, que los equipos revelan más al arrancar; Fried, usar Wireshark como referencia; e Iliushin, la huella TLS JA3.

## Antes de presentar

- Graba la demo entera como respaldo; lo pide el enunciado.
- Ensaya con cronómetro. Debería salir en torno a 16 min. Si bajas de 15, alarga la demo; si te pasas mucho, pon directamente el vídeo.
- Cierra en pantalla cualquier dato personal: hostnames con nombres, MAC reales de tu casa.
- Ten abierto `ejemplo_lab.pcap` por si falla la red.
- La exposición tiene que ser tuya y tienes que poder defender cualquier parte sin ayuda: repasa la metodología y la discusión del paper.
