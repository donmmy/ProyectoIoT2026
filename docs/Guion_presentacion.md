# Guion de la presentación – ¿Cuánto hay que escuchar?

Oscar Jiang Lin · 2026-12-15

Unos 6 min 35 s, 10 diapositivas. El tiempo de cada una va entre paréntesis. Si vas justo, acorta la demo: es lo único que se puede estirar o encoger.

## 1. Pregunta (55 s)

**Diapositiva 1 · Portada (15 s)**

"Hola, soy Oscar Jiang. Mi pregunta es cuánto hay que escuchar una red, sin enviar nada, para saber qué dispositivos IoT hay. Está pensado para auditorías de empresa sin aviso."

**Diapositiva 2 · La investigación (40 s)**

"Partí de dos hipótesis. H1: lo que los equipos anuncian por difusión, como mDNS o DHCP, basta para identificar el tipo en pocos paquetes. H2: para ver una exposición, como un Telnet abierto, hace falta el tráfico unicast del dispositivo, y un portátil por Wi-Fi no lo recibe. Lo mido en paquetes y segundos."

## 2. Instrumento (40 s)

**Diapositiva 3 · Cómo funciona (40 s)**

"El instrumento funciona en cinco pasos: captura, un sniffer que agrupa por MAC lo que cada equipo cuenta de sí mismo, reglas que suman puntos, informe con alertas y salidas. En modo solo escucha no envía ni un paquete, y se usa siempre con autorización por escrito."

## 3. Resultados (2 min 30 s)

**Diapositiva 4 · Validación (35 s)**

"Para validarlo analicé el mismo fichero con mi escáner y con Wireshark: coinciden los 156 dispositivos. Y todo el TCP era entre mi portátil y el router: ni un paquete unicast de un IoT. Es la primera evidencia de H2."

**Diapositiva 5 · Tiempos (1 min 10 s)**

"Este es el resultado principal, de cinco minutos en casa. El MacBook llega a confianza alta con un solo paquete, a los 9 segundos. La televisión tarda 93, porque no se anuncia antes. Los móviles solo preguntan y se quedan en baja. Con ventanas de 30 segundos el mismo MacBook salió con tres etiquetas distintas. H1 se cumple en paquetes, no en segundos: la ventana de escucha decide más que las reglas."

**Diapositiva 6 · La cámara (45 s)**

"La cámara es el equipo que más interesa y el que menos dice: en las seis capturas solo emite ARP. La identifico por el fabricante, con confianza baja, y no veo ningún puerto. H2 se confirma en lo observable: escuchando por Wi-Fi hago inventario, pero no veo la exposición. Capturar con el portátil como punto de acceso queda pendiente."

## 4. Demostración (1 min 15 s)

**Diapositiva 7 · Demo**

**Paso 1:** abre `abrir_interfaz.bat` (pide permisos de administrador).

**Paso 2:** elige Solo escucha, 60 s, y pulsa Iniciar. "Ahora está escuchando sin enviar nada."

**Paso 3:** enseña la tabla, selecciona un dispositivo y sus evidencias, y pulsa Ver gráficas. "Cada etiqueta dice de dónde sale."

**Plan B:** pon el vídeo grabado; si tampoco va, abre `ejemplos/ejemplo_lab.pcap` en el modo `.pcap`.

## 5. IA y conclusiones (1 min 15 s)

**Diapositiva 8 · IA (35 s)**

"La herramienta no usa IA: son reglas legibles. En el desarrollo usé Claude para código, pruebas y documentación; yo decidía y revisaba, y lo verifiqué con pruebas y Wireshark. Todo está en `docs/AI_USAGE.md`."

**Diapositiva 9 · Conclusiones (35 s)**

"Escuchar basta para el inventario, no para la exposición; el tiempo de escucha importa más que los paquetes; y una etiqueta de confianza baja es una hipótesis. No he encontrado vulnerabilidades nuevas, así que no hay divulgación en curso."

**Diapositiva 10 · Gracias (5 s)**

"Gracias, ¿alguna pregunta?"

## Preguntas que pueden caer

- **¿Por qué pasivo?** Para no alertar al IDS ni al personal ni alterar la red durante la auditoría. Además, funciona sobre una captura guardada.
- **¿No es ilegal escuchar el tráfico?** Sin autorización, sí. Con autorización por escrito y un alcance definido (redes y fechas), es una auditoría. En una auditoría sin aviso lo que no se sabe es el personal; la dirección sí lo autoriza.
- **¿Cómo se calcula la confianza?** Cada evidencia pesa 3 si es fuerte, 2 si es media y 1 si es débil. Una suma de 1 o 2 da confianza baja, de 3 o 4 media y de 5 o más alta.
- **¿De dónde salen los pesos?** Los propuso la IA y los aprobé yo; no están calibrados con datos. Es una limitación y está en el trabajo futuro, con `evaluate.py`.
- **¿Cómo sabes que acierta?** Comparé con Wireshark sobre la misma captura (156 de 156) y contrasté las etiquetas con los equipos de mi casa, que conozco. No he calculado una exactitud: con diez equipos no tendría sentido.
- **¿Por qué la cámara no da nada?** Solo habla con su nube, por unicast, y por Wi-Fi ese tráfico no llega al portátil. Para verlo hace falta que el portátil sea el punto de acceso o un switch con port mirroring.
- **¿Por qué no aprendizaje automático?** Exige un conjunto de datos etiquetado que no tengo, y el auditor no podría explicar por qué sale una etiqueta. Con reglas, cada etiqueta lleva sus evidencias.
- **¿Son generalizables los tiempos?** No: son de una red y unos equipos concretos. Lo generalizable es cualitativo: la ventana manda, la confianza baja no es fiable y sin unicast no se ve la exposición.
- **¿Has encontrado alguna vulnerabilidad?** No. La búsqueda de CVE solo consulta vulnerabilidades ya públicas.

## Antes de presentar

- Graba la demo entera como respaldo; lo pide el enunciado.
- Ensaya con cronómetro. Si te pasas de 7 minutos, acorta la demo o pon directamente el vídeo.
- Cierra en pantalla cualquier dato personal: hostnames con nombres, MAC reales de tu casa.
- Ten abierto `ejemplo_lab.pcap` por si falla la red.
- La exposición tiene que ser tuya y tienes que poder defender cualquier parte sin ayuda: repasa la metodología y la discusión del paper.
