# Capítulo 14. Monitorización de red: tcpdump, Wireshark, Zeek y Suricata

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 14 horas · **Certificaciones relacionadas:** CySA+, BTL1, GCIA, GMON, GNFA, CCD, Wireshark Certified Analyst (WCA)

## Lo que aprenderás

- Qué es la **NSM** (*Network Security Monitoring*) y qué tipos de datos de red existen.
- **Dónde y cómo capturar** tráfico: SPAN, TAP, en la nube.
- **tcpdump** y los filtros **BPF**.
- **Wireshark** a fondo: filtros de visualización, seguir flujos, exportar objetos, estadísticas.
- **Zeek**: convertir el tráfico en registros estructurados (conn, dns, http, ssl, files…).
- **Suricata**: IDS/IPS basado en firmas; anatomía de una regla; `eve.json`.
- **NetFlow/IPFIX** y metadatos a gran escala.
- Cazar en la red: **beaconing**, **túneles DNS**, **exfiltración**, **movimiento lateral**, huellas **JA3/JA4**.

> 💡 **Analogía.** Monitorizar la red es como tener **cámaras de tráfico** en una ciudad. El **PCAP completo** es la grabación de vídeo de todo (detalle total, pero ocupa muchísimo). Los **logs de Zeek y NetFlow** son el registro de matrículas, horas y trayectos (poco espacio, permite buscar patrones durante meses). **Suricata** es el radar que salta cuando un coche concreto (firma) pasa por ahí.

---

## 14.1 Tipos de datos de red

| Tipo | Qué contiene | Tamaño | Retención típica | Herramientas |
|---|---|---|---|---|
| **Captura completa (PCAP)** | Todos los bytes de todos los paquetes | Enorme | Horas–días | tcpdump, Wireshark, Arkime, Stenographer |
| **Datos de sesión / flujo** | Quién habló con quién, cuándo, cuánto, puertos | Pequeño | Meses–años | NetFlow/IPFIX, Zeek `conn.log`, VPC Flow Logs |
| **Datos de transacción / metadatos** | Detalles de protocolo: consultas DNS, URLs, certificados, ficheros | Mediano | Semanas–meses | **Zeek**, logs de proxy y DNS |
| **Alertas** | Coincidencias con firmas o anomalías | Muy pequeño | Meses | **Suricata**, Snort, NGFW/IPS |
| **Datos estadísticos** | Volúmenes, tendencias | Mínimo | Años | Cualquier herramienta de monitorización |

> 📌 **Clave.** Un buen programa de NSM combina **alertas** (para saber dónde mirar), **metadatos** (para investigar y cazar) y **PCAP** selectivo (para confirmar y extraer evidencias).

---

## 14.2 Dónde y cómo capturar

| Método | Cómo funciona | Pros | Contras |
|---|---|---|---|
| **SPAN / port mirroring** | El switch copia el tráfico de puertos/VLAN a un puerto de monitorización | Barato, configurable | Puede descartar paquetes con carga alta; consume CPU del switch |
| **TAP de red** | Dispositivo físico que duplica la señal del cable | Fiel, sin pérdidas, pasivo | Coste; requiere cortar el enlace para instalarlo |
| **Agente en el host** | Captura en el propio equipo (tcpdump, pktmon en Windows, Npcap) | Ve el tráfico del propio equipo, incluido el que nunca pasa por un switch monitorizado | Por host; no escala |
| **En la nube** | **VPC Traffic Mirroring** (AWS), **Virtual Network TAP / vTAP** (Azure), **Packet Mirroring** (GCP); y **flow logs** | Visibilidad en la nube | Coste; configuración por recurso |

¿Dónde colocar los sensores? En los **puntos de estrangulamiento**: salida a Internet (detrás del firewall), entre zonas internas críticas (usuarios ↔ servidores, hacia el Tier 0), en la DMZ y en los centros de datos.

```bash
# Linux: capturar en un puerto SPAN sin IP (interfaz en modo promiscuo)
$ sudo ip link set eth1 up promisc on
# Windows 10/11/Server 2019+: captura nativa sin instalar nada
PS C:\> pktmon start --capture --pkt-size 0 -f C:\captura.etl
PS C:\> pktmon stop; pktmon etl2pcap C:\captura.etl -o C:\captura.pcapng
```

---

## 14.3 tcpdump

**tcpdump** es la herramienta de captura de línea de comandos por excelencia. Usa filtros **BPF** (*Berkeley Packet Filter*) que se aplican **al capturar**.

| Opción | Significado |
|---|---|
| `-i eth0` / `-i any` | Interfaz |
| `-n` / `-nn` | No resolver nombres (ni puertos) — más rápido y no genera tráfico DNS |
| `-w fichero.pcap` | Guardar en fichero |
| `-r fichero.pcap` | Leer fichero |
| `-c 100` | Capturar 100 paquetes |
| `-s 0` | Paquete completo (por defecto en versiones modernas) |
| `-A` / `-X` | Mostrar contenido en ASCII / hex+ASCII |
| `-C 100 -W 20` | Rotar ficheros de 100 MB, máximo 20 (búfer circular) |
| `-G 3600` | Nuevo fichero cada hora |
| `-v`, `-vv` | Más detalle |

Filtros BPF esenciales:

```bash
$ sudo tcpdump -nni eth0 host 10.10.0.21                       # tráfico de/hacia un equipo
$ sudo tcpdump -nni eth0 src 10.10.0.21 and dst port 443       # salida HTTPS de un equipo
$ sudo tcpdump -nni eth0 net 10.10.0.0/24 and not port 22      # una red, excepto SSH
$ sudo tcpdump -nni eth0 port 53                               # DNS
$ sudo tcpdump -nni eth0 'tcp[tcpflags] & (tcp-syn) != 0 and tcp[tcpflags] & (tcp-ack) == 0'   # solo SYN (escaneos, nuevas conexiones)
$ sudo tcpdump -nni eth0 icmp                                  # ICMP
$ sudo tcpdump -nni eth0 'tcp port 80 and (tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x47455420)'   # peticiones HTTP GET
$ sudo tcpdump -nni eth0 -w /data/pcap/sensor-%Y%m%d-%H%M.pcap -G 3600 -C 1000   # captura continua rotada
```

![tcpdump capturando un saludo TCP y una consulta DNS](capturas/tcpdump-basico.svg)

---

## 14.4 Wireshark

**Wireshark** es el analizador de protocolos gráfico de referencia: entiende miles de protocolos y permite «diseccionar» cada paquete.

![Interfaz de Wireshark analizando tráfico sospechoso](capturas/gui-wireshark.png)

La ventana tiene tres paneles: **lista de paquetes**, **detalle** (capas desplegables) y **bytes** (hex). Además, los **filtros de visualización** (distintos de los BPF de captura) son su gran poder.

### Filtros de visualización imprescindibles

| Filtro | Qué muestra |
|---|---|
| `ip.addr == 10.10.0.21` | Tráfico de/hacia esa IP |
| `ip.src == 10.10.0.21 && tcp.dstport == 443` | Salida HTTPS de esa IP |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Inicios de conexión |
| `tcp.flags.reset == 1` | Conexiones rechazadas |
| `dns` / `dns.qry.name contains "dominio"` | DNS / consultas de un dominio |
| `dns.flags.rcode == 3` | Respuestas NXDOMAIN (dominio inexistente: DGA) |
| `http.request` | Peticiones HTTP |
| `http.request.method == "POST"` | Envíos de datos |
| `http.user_agent contains "curl"` | User-Agent concreto |
| `tls.handshake.type == 1` | **ClientHello** de TLS (ver el **SNI**) |
| `tls.handshake.extensions_server_name contains "ejemplo"` | Conexiones TLS a un dominio |
| `smb2` / `smb2.cmd == 5` | SMB2 / aperturas de fichero |
| `kerberos.msg_type == 13` | Respuestas TGS de Kerberos (Kerberoasting en la red) |
| `ntlmssp` | Autenticaciones NTLM |
| `frame contains "password"` | Paquetes que contienen una cadena |
| `!(arp or dns or icmp)` | Quitar ruido |
| `tcp.analysis.flags` | Problemas TCP (retransmisiones, etc.) |

### Funciones que usarás en cada investigación

| Función | Menú | Para qué |
|---|---|---|
| **Seguir flujo** (*Follow TCP/HTTP/TLS Stream*) | Clic derecho → *Follow* | Ver la conversación completa como texto |
| **Exportar objetos** | *File → Export Objects → HTTP / SMB / IMF / TFTP* | **Extraer ficheros** transferidos (malware descargado) |
| **Estadísticas → Conversations / Endpoints** | *Statistics* | Quién habló más con quién |
| **Estadísticas → Protocol Hierarchy** | *Statistics* | Qué protocolos hay |
| **Estadísticas → I/O Graph** | *Statistics* | Picos de tráfico, periodicidad |
| **Resolver nombres / GeoIP** | *View → Name Resolution*, *Preferences → GeoIP* | Contexto |
| **Descifrar TLS** con *SSLKEYLOGFILE* | *Preferences → Protocols → TLS* | Ver el contenido cifrado de **tu propio** navegador/laboratorio |
| **Perfiles y columnas personalizadas** | | Añade columnas como `http.host`, `tls.handshake.extensions_server_name`, `dns.qry.name` |

**TShark** es la versión de línea de comandos, ideal para automatizar:

```bash
$ tshark -r infeccion.pcap -Y "http.request" -T fields -e frame.time -e ip.src -e http.host -e http.request.uri -e http.user_agent
$ tshark -r infeccion.pcap -Y "tls.handshake.type == 1" -T fields -e ip.dst -e tls.handshake.extensions_server_name | sort | uniq -c | sort -rn
$ tshark -r infeccion.pcap -q -z conv,ip
$ tshark -r infeccion.pcap --export-objects http,./objetos_http
```

> 🧪 **Práctica 14.1 — Tu primera infección en PCAP.** Descarga un ejercicio de **Malware-Traffic-Analysis.net** (los ficheros están protegidos con contraseña porque contienen malware real: **solo en la VM de análisis aislada**). Responde: IP, MAC y nombre de host de la víctima; usuario de dominio; dominio/IP del C2; qué ficheros se descargaron (exporta objetos y calcula su SHA-256); qué familia de malware es. Así se trabaja en un SOC.

---

## 14.5 Zeek: el tráfico convertido en registros

**Zeek** (antes Bro) no es un IDS de firmas: es un **motor de análisis de red** que observa el tráfico y genera **registros estructurados** de cada protocolo. Es la base de Security Onion, Corelight y muchos SOC.

```bash
# Analizar un PCAP con Zeek (genera los .log en el directorio actual)
$ zeek -C -r infeccion.pcap local
$ ls *.log
conn.log  dns.log  files.log  http.log  ssl.log  x509.log  notice.log  weird.log ...
```

| Log | Contenido | Preguntas que responde |
|---|---|---|
| `conn.log` | **Cada conexión**: IPs, puertos, protocolo, duración, bytes, estado | ¿Con quién habló? ¿Cuánto? ¿Cuánto duró? |
| `dns.log` | Consultas y respuestas DNS | ¿Qué dominios se resolvieron? ¿NXDOMAIN en masa? |
| `http.log` | Peticiones HTTP: host, URI, método, User-Agent, códigos | ¿Qué se descargó? ¿Qué User-Agent raro? |
| `ssl.log` | Sesiones TLS: SNI, versión, cifrado, **JA3/JA4** (con paquetes) | ¿A qué dominios cifrados? ¿Certificados autofirmados? |
| `x509.log` | Certificados | Emisor, validez, sujetos sospechosos |
| `files.log` | Ficheros vistos en la red (con hashes) | ¿Qué ejecutables viajaron? |
| `smb_files.log`, `smb_mapping.log`, `dce_rpc.log` | SMB y RPC | **Movimiento lateral**, PsExec, DCSync (DRSUAPI) |
| `kerberos.log`, `ntlm.log` | Autenticaciones | Kerberoasting (RC4), uso de NTLM |
| `ssh.log`, `rdp.log` | Sesiones remotas | Accesos remotos |
| `notice.log` | Avisos de los scripts de detección | |
| `weird.log` | Anomalías de protocolo | Evasión, herramientas raras |

Campos clave de `conn.log`: `ts`, `uid` (identificador que enlaza con los demás logs), `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state` (`S0` = SYN sin respuesta, `SF` = normal, `REJ` = rechazada…).

```bash
# zeek-cut extrae columnas por nombre
$ cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service duration orig_bytes resp_bytes | sort -k8 -nr | head
# Conexiones más largas (posible C2 o túnel)
$ cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p duration | sort -k4 -nr | head
# Top de dominios consultados
$ cat dns.log | zeek-cut query | sort | uniq -c | sort -rn | head -20
# SNI de TLS
$ cat ssl.log | zeek-cut id.orig_h server_name | sort | uniq -c | sort -rn
# Ejecutables transferidos
$ cat files.log | zeek-cut mime_type filename sha256 | grep -Ei "exe|dosexec|x-msdownload"
# Si Zeek genera JSON (LogAscii::use_json=T), usa jq:
$ jq -r 'select(.service=="dns") | [.["id.orig_h"], .["id.resp_h"]] | @tsv' conn.log | sort | uniq -c
```

![Analizando conn.log y dns.log de Zeek](capturas/zeek-cut.svg)

### Detectar beaconing con RITA

Muchos malware contactan con su C2 a **intervalos regulares** (*beaconing*), por ejemplo cada 60 segundos con un pequeño *jitter*. **RITA** (*Real Intelligence Threat Analytics*, de Active Countermeasures, gratuita) analiza logs de Zeek y puntúa: beaconing, conexiones largas, túneles DNS, IPs en listas negras.

```bash
$ rita import --database caso01 --logs ./zeek_logs/
$ rita view caso01      # interfaz de terminal con las conexiones más «beacon-like»
```

> 💡 **Analogía del beaconing.** Un empleado que llama a casa cada hora en punto, exactamente con la misma duración, todos los días, aunque no haya nadie… Es un comportamiento de máquina, no de persona.

---

## 14.6 Suricata: IDS/IPS de firmas (y más)

**Suricata** (OISF) es un motor **IDS/IPS** multihilo que inspecciona el tráfico con **reglas** (firmas), y además genera registros de protocolos (como Zeek, en formato `eve.json`) y extrae ficheros.

| Modo | Comportamiento |
|---|---|
| **IDS** | Pasivo (sobre copia del tráfico): solo alerta |
| **IPS** | En línea (*inline*): puede **bloquear** (`drop`) |

### Anatomía de una regla

```
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB Descarga de ejecutable desde IP directa";
  flow:established,to_server; http.method; content:"GET";
  http.uri; content:".exe"; endswith;
  http.host; pcre:"/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$/";
  classtype:trojan-activity; sid:9000001; rev:1;
  metadata:mitre_technique_id T1105, created_at 2026_12_07;)
```

| Parte | Significado |
|---|---|
| `alert` | Acción: `alert`, `drop`, `reject`, `pass` |
| `http` | Protocolo (Suricata entiende el protocolo aunque vaya por otro puerto) |
| `$HOME_NET any -> $EXTERNAL_NET any` | Origen, puertos, dirección, destino |
| `msg` | Texto de la alerta |
| `flow` | Estado/dirección de la conexión |
| `http.method`, `http.uri`, `http.host` | **Buffers** de protocolo sobre los que buscar |
| `content` / `pcre` | Contenido literal / expresión regular |
| `classtype`, `sid`, `rev`, `metadata` | Clasificación, identificador único, revisión, metadatos (ATT&CK) |

Conjuntos de reglas: **ET Open** (Proofpoint Emerging Threats, gratuito), ET Pro (comercial), reglas de Abuse.ch (SSLBL, URLhaus), **Snort/Talos**.

```bash
$ sudo apt install suricata
$ sudo suricata-update                       # descarga ET Open y otras fuentes habilitadas
$ sudo suricata-update list-sources          # fuentes disponibles
$ sudo suricata -T -c /etc/suricata/suricata.yaml   # probar configuración
$ sudo suricata -r infeccion.pcap -l ./salida/      # analizar un PCAP
$ cat salida/fast.log | head
$ jq -c 'select(.event_type=="alert") | {ts:.timestamp, src:.src_ip, dst:.dest_ip, firma:.alert.signature}' salida/eve.json | head
```

![Alertas de Suricata analizando un PCAP](capturas/suricata-alertas.svg)

> ⚠️ **Ajuste (tuning).** Un IDS recién instalado genera **miles de alertas**, muchas irrelevantes. Desactiva reglas que no aplican a tu entorno (`disable.conf`), ajusta `HOME_NET`, usa `threshold`/`suppress` para el ruido y prioriza por `severity`. Un IDS sin ajustar es un IDS que nadie mira.

### Snort

**Snort** (Cisco Talos) es el IDS histórico; **Snort 3** es multihilo y moderno. Su sintaxis de reglas es muy parecida a la de Suricata (Suricata nació compatible).

---

## 14.7 NetFlow/IPFIX y flow logs

**NetFlow** (Cisco) / **IPFIX** (estándar) / **sFlow**: los routers, switches y firewalls exportan **registros de flujo** (IP origen/destino, puertos, protocolo, bytes, paquetes, tiempos) a un **colector**. No contienen el contenido, pero son baratos, escalan a redes enormes y permiten **meses de retención**.

En la nube, el equivalente son los **flow logs**: **AWS VPC Flow Logs**, **Azure VNet Flow Logs** (sustituyen a los NSG Flow Logs), **GCP VPC Flow Logs** (cap. 19–22).

Herramientas: **nfdump/NfSen**, **ntopng**, **ElastiFlow**, **Akvorado**, los módulos de flujos de los SIEM.

```bash
$ nfdump -R /var/cache/nfdump -s ip/bytes -n 10                          # top IPs por bytes
$ nfdump -R /var/cache/nfdump 'dst port 445 and not dst net 10.0.0.0/8'   # SMB saliendo a Internet (¡nunca debería!)
```

---

## 14.8 Cazar en la red: patrones de ataque

| Patrón | Qué buscar | Fuentes |
|---|---|---|
| **Beaconing (C2)** | Conexiones periódicas al mismo destino, tamaño similar, 24/7; dominios recientes; SNI raros; JA3/JA4 no de navegador | Zeek `conn`/`ssl`, RITA, proxy |
| **Túnel DNS** | Subdominios largos y aleatorios (`aGVsbG8gd29ybGQ.t.ejemplo.com`), muchos registros **TXT/NULL**, volumen alto de consultas a un único dominio, entropía alta | Zeek `dns`, logs del resolver |
| **DGA** | Ráfagas de NXDOMAIN a dominios aleatorios | Zeek `dns`, resolver |
| **Exfiltración** | Bytes salientes (`orig_bytes`) muy superiores a los entrantes; subidas a servicios de almacenamiento (MEGA, transfer.sh, Dropbox), FTP/SFTP salientes, `rclone` | Flujos, proxy, Zeek |
| **Movimiento lateral** | SMB/RPC/WinRM/RDP **entre estaciones**; `\\equipo\ADMIN$`, `\\equipo\C$`; servicios creados por RPC (`svcctl`, PsExec); WMI (`IWbemServices`) | Zeek `smb_*`, `dce_rpc`, firewall interno |
| **Escaneo interno** | Una IP con conexiones a muchas IPs/puertos, muchos `S0`/`REJ` | Zeek `conn`, firewall |
| **Kerberoasting / AS-REP** | Kerberos TGS-REP con cifrado RC4 en masa | Zeek `kerberos.log` |
| **DCSync** | `DRSGetNCChanges` (DRSUAPI) desde una IP que no es un DC | Zeek `dce_rpc.log` |
| **Herramientas de acceso remoto** | Conexiones a AnyDesk, TeamViewer, ScreenConnect, Atera, Splashtop no autorizados | SNI, DNS, JA3 |
| **Tráfico en claro sensible** | Credenciales en HTTP/FTP/Telnet/LDAP sin cifrar | Zeek `http`, `ftp`, `ntlm` |

### JA3, JA3S y JA4+

**JA3** calcula un hash MD5 de los campos del **ClientHello** TLS (versión, cifrados, extensiones, curvas, formatos). Como cada software TLS «saluda» de forma ligeramente distinta, la huella identifica **familias de clientes**: un C2 de Cobalt Strike con su configuración por defecto, un script de Python, un navegador concreto… **JA3S** hace lo mismo con la respuesta del servidor. **JA4+** (FoxIO, 2023) es la evolución: huellas más legibles y robustas (por ejemplo, resistentes a la aleatorización del orden de extensiones de Chrome), y variantes para HTTP (JA4H), SSH (JA4SSH), certificados (JA4X)…

> ⚠️ Las huellas TLS **no son pruebas**: muchas aplicaciones legítimas comparten huella y los atacantes pueden imitar la de un navegador. Úsalas como **indicio** que se combina con otros (dominio, periodicidad, proceso en el EDR).

---

## 14.9 Plataformas integradas

| Plataforma | Qué integra |
|---|---|
| **Security Onion** (gratuito) | Zeek, Suricata, Stenographer (PCAP), Elastic, interfaz de casos y *hunting*, CyberChef, Playbooks |
| **Arkime** (antes Moloch) | Captura y **indexación de PCAP** a gran escala, con búsqueda por sesión |
| **Malcolm** (CISA/INL) | Zeek + Suricata + Arkime + OpenSearch, con enfoque en **OT/ICS** |
| **Corelight** | Zeek comercial con sensores y analítica |
| **NDR comerciales** | Vectra, Darktrace, ExtraHop, Cisco Secure Network Analytics: detección por comportamiento y aprendizaje automático |

## 14.10 Práctica integrada

> 🧪 **Práctica 14.2 — Del PCAP a la historia.** Con un PCAP de infección (Malware-Traffic-Analysis o el que generes en tu laboratorio con Atomic Red Team):
> 1. Pásalo por **Zeek** y **Suricata** (`zeek -C -r`, `suricata -r`).
> 2. Construye una **línea temporal**: primera conexión sospechosa, descarga, C2, movimiento lateral.
> 3. Extrae los ficheros con Wireshark (*Export Objects*) y calcula sus hashes.
> 4. Escribe una **regla Suricata** propia que detecte el C2 (por SNI o URI) y verifica que salta al volver a pasar el PCAP.
> 5. Redacta un informe de una página: resumen, indicadores (IOC), técnicas ATT&CK, recomendaciones.

> 🧪 **Práctica 14.3 — Simula un túnel DNS.** En el laboratorio, con una herramienta como `dnscat2` o `iodine` entre ATK01 y SRV-LNX01, genera un túnel. Después búscalo en `dns.log`: longitud media de las consultas, número de consultas por dominio, tipos de registro. Escribe una consulta que lo detecte (p. ej., consultas de más de 50 caracteres a un mismo dominio de segundo nivel más de 100 veces por hora).

## Resumen

- La NSM combina **alertas** (Suricata), **metadatos** (Zeek, proxy, DNS), **flujos** (NetFlow) y **PCAP** selectivo.
- Captura en puntos de estrangulamiento mediante **SPAN, TAP** o *mirroring* en la nube.
- **tcpdump** (filtros BPF al capturar) y **Wireshark/TShark** (filtros de visualización, seguir flujos, exportar objetos).
- **Zeek** genera `conn`, `dns`, `http`, `ssl`, `files`, `smb`, `kerberos`, `dce_rpc`…, enlazados por `uid`; **RITA** detecta beaconing.
- **Suricata**: reglas con acción, cabecera y opciones; **ET Open**; `eve.json` con `jq`; ajustar para reducir ruido.
- Patrones de caza: **beaconing, túneles DNS, DGA, exfiltración, movimiento lateral, escaneos**, huellas **JA3/JA4**.

## Autoevaluación

1. ¿Qué diferencia hay entre un filtro BPF y un filtro de visualización de Wireshark?
2. ¿Qué filtro de Wireshark usarías para ver todos los SNI de TLS?
3. ¿Qué significa `conn_state = S0` en Zeek y en qué ataque lo verás en masa?
4. Describe tres características de un túnel DNS.
5. Escribe la cabecera de una regla Suricata que alerte de SMB (445) saliendo hacia Internet.
6. ¿Por qué una huella JA3 no basta para declarar un incidente?

<details>
<summary><strong>Soluciones</strong></summary>

1. El BPF se aplica al **capturar** (decide qué se guarda) con sintaxis de tcpdump; el filtro de visualización se aplica **después**, sobre lo capturado, con la sintaxis de campos de Wireshark.
2. `tls.handshake.type == 1` y añadir la columna `tls.handshake.extensions_server_name` (o filtrar por ese campo).
3. Se envió el SYN y no hubo respuesta. En masa, indica **escaneos** (puertos filtrados/hosts inexistentes) o C2 caídos.
4. Subdominios largos y de alta entropía, gran volumen de consultas a un mismo dominio, uso de registros TXT/NULL/CNAME inusuales, respuestas grandes.
5. `alert tcp $HOME_NET any -> $EXTERNAL_NET 445 (msg:"SMB saliente a Internet"; flow:to_server; flags:S; sid:9000002; rev:1;)`
6. Porque muchas aplicaciones legítimas comparten huella y los atacantes pueden imitar las de navegadores; es un indicio que hay que correlacionar con otras evidencias.
</details>

## Referencias

- Chris Sanders, *Practical Packet Analysis* (3.ª ed.) y *Applied Network Security Monitoring*.
- Richard Bejtlich, *The Practice of Network Security Monitoring*.
- Zeek: <https://docs.zeek.org> · Suricata: <https://docs.suricata.io> · Security Onion: <https://docs.securityonion.net>
- Malware-Traffic-Analysis.net (Brad Duncan): ejercicios con PCAP reales.
- FoxIO, *JA4+ Network Fingerprinting*.
- SANS SEC503 (*Network Monitoring and Threat Detection In-Depth*) — base de GCIA.
