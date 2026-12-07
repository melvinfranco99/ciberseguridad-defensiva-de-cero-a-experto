# Capítulo 3. Redes desde cero

**Nivel:** 🟢 Principiante → 🟡 Intermedio · **Tiempo estimado:** 8 horas · **Certificaciones relacionadas:** CompTIA Network+, CCNA (fundamentos), Security+ (dominio 3), ISC2 CC (dominio 4)

## Lo que aprenderás

- Cómo viaja la información por una red: los modelos **OSI** y **TCP/IP** con una analogía postal.
- Direcciones **MAC**, **IPv4**, **IPv6**, máscaras, **CIDR** y cálculo de **subredes**.
- **TCP vs. UDP**, el saludo de tres vías y los **puertos**.
- Los protocolos esenciales: **ARP, DHCP, DNS, HTTP/HTTPS, ICMP, NAT** y **enrutamiento**.
- Switches, routers, **VLAN**, firewalls y dónde encaja cada uno.
- Los comandos de red imprescindibles en Linux y Windows.
- Por qué cada protocolo es interesante para un atacante… y cómo lo vigila el defensor.

> 📌 **Clave.** Si solo pudieras dominar una cosa técnica en seguridad defensiva, que sean las **redes**. Todos los ataques modernos se mueven por la red: llegan por ella, se propagan por ella y sacan los datos por ella.

---

## 3.1 La analogía postal: modelo OSI y TCP/IP

Enviar un dato por la red se parece mucho a enviar una carta:

1. Escribes el **contenido** (la aplicación: un correo, una página web).
2. Lo metes en un **sobre** con el nombre del departamento del destinatario (el **puerto**: ¿lo lee el servicio web o el de correo?).
3. El sobre va en una **saca** con la dirección postal (la **dirección IP**: a qué edificio va).
4. El cartero de tu barrio lleva la saca a la **oficina más cercana**, de buzón en buzón (la **dirección MAC**: el siguiente salto físico).
5. Viaja por carreteras, camiones, aviones (el **medio físico**: cables, fibra, radio).

Cada «capa» añade su propio envoltorio (**encapsulación**) y en el destino se van quitando en orden inverso (**desencapsulación**).

![Las capas de red como un envío postal](img/osi-postal.svg)

### El modelo OSI (7 capas) y el modelo TCP/IP (4 capas)

| # | Capa OSI | Qué hace | Unidad | Ejemplos | Capa TCP/IP | Ataques típicos |
|---|---|---|---|---|---|---|
| 7 | **Aplicación** | Servicios para el usuario | Datos | HTTP, DNS, SMTP, SSH, SMB, RDP | Aplicación | Inyección SQL, phishing, explotación de servicios |
| 6 | **Presentación** | Formato, cifrado, compresión | Datos | TLS, codificaciones, JPEG | Aplicación | Ataques a TLS, *downgrade* |
| 5 | **Sesión** | Abre/mantiene/cierra diálogos | Datos | RPC, NetBIOS | Aplicación | Secuestro de sesión |
| 4 | **Transporte** | Entrega extremo a extremo, puertos | **Segmento** (TCP) / **Datagrama** (UDP) | TCP, UDP | Transporte | Escaneo de puertos, SYN flood |
| 3 | **Red** | Direccionamiento lógico y enrutamiento | **Paquete** | IP, ICMP, IPsec | Internet | Suplantación de IP, ataques de enrutamiento |
| 2 | **Enlace** | Entrega en la red local | **Trama** | Ethernet, Wi-Fi (802.11), ARP, VLAN | Acceso a red | ARP spoofing, MAC flooding, VLAN hopping |
| 1 | **Física** | Bits por el medio | Bits | Cable, fibra, radio | Acceso a red | Pinchar cables, interferencias (jamming) |

> 💡 **Regla mnemotécnica** (de abajo arriba, en inglés): *«Please Do Not Throw Sausage Pizza Away»* → Physical, Data link, Network, Transport, Session, Presentation, Application.

```mermaid
flowchart LR
    subgraph Emisor
    A7[Datos HTTP] --> A4[+ cabecera TCP<br/>puertos] --> A3[+ cabecera IP<br/>direcciones IP] --> A2[+ cabecera Ethernet<br/>direcciones MAC] --> A1[bits 0101…]
    end
    A1 == cable / Wi-Fi ==> B1
    subgraph Receptor
    B1[bits] --> B2[quita Ethernet] --> B3[quita IP] --> B4[quita TCP] --> B7[Datos HTTP]
    end
```

> 📌 **Clave.** En la práctica profesional casi siempre se habla en **números de capa OSI**: «un firewall de capa 7», «un balanceador de capa 4», «un problema de capa 2». Apréndetelos.

---

## 3.2 Capa 2: direcciones MAC, switches y ARP

### La dirección MAC

Cada tarjeta de red tiene una **dirección MAC** de 48 bits, escrita en hexadecimal: `3C:52:82:1A:9F:07`. Los 3 primeros bytes (**OUI**) identifican al fabricante (`3C:52:82` → HP). Solo tiene sentido **dentro de la red local**: los routers no la reenvían.

> ⚠️ **Cuidado.** La MAC **se puede cambiar** por software en segundos. Por eso filtrar el Wi-Fi «por MAC» no es una medida de seguridad seria. Los móviles modernos, además, usan **MAC aleatorias** por privacidad.

### El switch

Un **switch** conecta equipos de la misma red local y aprende en qué puerto está cada MAC (tabla **CAM**). Así envía cada trama solo al puerto correcto (a diferencia de los antiguos *hubs*, que lo repetían todo a todos).

### ARP: de IP a MAC

Cuando tu equipo quiere hablar con `192.168.1.1` en su red local, necesita su MAC. Grita a todos (*broadcast*): «¿Quién tiene la IP 192.168.1.1?». El dueño responde: «Yo, mi MAC es `aa:bb:cc:…`». Esto es **ARP** (*Address Resolution Protocol*).

```mermaid
sequenceDiagram
    participant PC as PC 192.168.1.20
    participant Todos as Todos (broadcast)
    participant R as Router 192.168.1.1
    PC->>Todos: ARP Request: ¿Quién tiene 192.168.1.1? Díselo a 192.168.1.20
    R-->>PC: ARP Reply: 192.168.1.1 está en aa:bb:cc:11:22:33
    Note over PC: Guarda la respuesta en su caché ARP
```

**El problema:** ARP **no tiene autenticación**. Cualquiera puede responder «yo soy el router». Es el ataque **ARP spoofing / poisoning**: el atacante se coloca en medio (*Man-in-the-Middle*, MitM) y ve todo el tráfico.

> 🛡️ **Defensa.** *Dynamic ARP Inspection* (DAI) y *DHCP snooping* en los switches gestionables; segmentación con VLAN; cifrado extremo a extremo (TLS) para que aunque intercepten no puedan leer; **802.1X** para que solo se conecten equipos autorizados.
>
> 🔍 **Detección.** Varias IPs con la misma MAC en la caché ARP, o cambios frecuentes de la MAC del *gateway*. Herramientas como **arpwatch**, Zeek o el IDS lo detectan.

```bash
$ ip neigh          # caché ARP en Linux
```
```powershell
PS C:\> arp -a       # caché ARP en Windows
```

### VLAN

Una **VLAN** divide un switch físico en varios switches lógicos independientes. Los equipos de la VLAN 10 (Contabilidad) no ven a los de la VLAN 20 (Invitados) sin pasar por un router o firewall. Es la herramienta básica de **segmentación** (cap. 13). El estándar es **802.1Q**: añade una etiqueta (*tag*) con el número de VLAN a la trama.

---

## 3.3 Capa 3: direcciones IP

### IPv4

Una dirección **IPv4** tiene 32 bits, escritos como cuatro números decimales de 0 a 255 separados por puntos (**notación decimal punteada**): `192.168.1.20`.

Cada dirección tiene dos partes: la **red** (el «barrio») y el **host** (la «casa»). La **máscara** dice dónde está la frontera:

```
IP:       192.168.1.20      11000000.10101000.00000001.00010100
Máscara:  255.255.255.0     11111111.11111111.11111111.00000000
          └──── red ────┘└host┘
Red:      192.168.1.0/24
```

La notación **CIDR** `/24` indica cuántos bits son de red (24 unos en la máscara).

### Rangos especiales que debes conocer de memoria

| Rango | Uso | Comentario de seguridad |
|---|---|---|
| `10.0.0.0/8` | Privado (RFC 1918) | Redes internas de empresas |
| `172.16.0.0/12` (172.16–172.31) | Privado (RFC 1918) | Docker usa `172.17.0.0/16` por defecto |
| `192.168.0.0/16` | Privado (RFC 1918) | Redes domésticas |
| `127.0.0.0/8` | *Loopback* (el propio equipo) | `127.0.0.1` = «yo mismo» |
| `169.254.0.0/16` | *Link-local* (APIPA) | El equipo no obtuvo IP por DHCP. ¡Y `169.254.169.254` es el **servicio de metadatos** de la nube! (cap. 18) |
| `100.64.0.0/10` | CGNAT de operadores | Compartida por muchos clientes de un ISP |
| `0.0.0.0` | «Cualquier dirección» | Un servicio escuchando en `0.0.0.0` acepta conexiones por **todas** las interfaces |
| `224.0.0.0/4` | Multicast | |
| `255.255.255.255` | Broadcast limitado | |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | Documentación (RFC 5737) | Las usamos en este libro como IPs «de atacante» ficticias |

Las IPs privadas **no se enrutan en Internet**. Para salir, el router hace **NAT** (traducción de direcciones): sustituye tu IP privada por su IP pública.

> 💡 **Analogía del NAT.** Es la centralita de una empresa: todos los empleados tienen extensiones internas (IPs privadas), pero cuando llaman fuera, el destinatario ve el número general de la empresa (IP pública). Para recibir una llamada directa desde fuera, la centralita necesita una regla que diga a qué extensión pasarla (**redirección de puertos**).

### Cálculo de subredes (subnetting) paso a paso

Es una habilidad que te pedirán en exámenes (Network+, CCNA) y que usarás al diseñar segmentación y reglas de firewall.

**Fórmulas:**

- Número de direcciones de una red `/n` = 2^(32 − n)
- Hosts utilizables = 2^(32 − n) − 2 (se restan la dirección de **red** y la de **broadcast**)

| CIDR | Máscara | Direcciones | Hosts útiles | Uso típico |
|---|---|---|---|---|
| /8 | 255.0.0.0 | 16.777.216 | 16.777.214 | Grandes bloques |
| /16 | 255.255.0.0 | 65.536 | 65.534 | Campus, VPC en la nube |
| /22 | 255.255.252.0 | 1.024 | 1.022 | Sede grande |
| /24 | 255.255.255.0 | 256 | 254 | LAN típica |
| /25 | 255.255.255.128 | 128 | 126 | |
| /26 | 255.255.255.192 | 64 | 62 | |
| /27 | 255.255.255.224 | 32 | 30 | VLAN pequeña |
| /28 | 255.255.255.240 | 16 | 14 | DMZ pequeña |
| /29 | 255.255.255.248 | 8 | 6 | |
| /30 | 255.255.255.252 | 4 | 2 | Enlace punto a punto |
| /32 | 255.255.255.255 | 1 | 1 (host concreto) | Reglas de firewall para una IP |

**Ejemplo resuelto.** ¿A qué red pertenece `10.20.37.200/26` y cuál es su rango?

1. `/26` → la máscara en el último byte es `11000000` = 192 → bloques de **64** (256 − 192).
2. Bloques en el último byte: 0, 64, 128, **192**, … → 200 cae en el bloque que empieza en **192**.
3. Red: `10.20.37.192` · Broadcast: `10.20.37.255` · Hosts: `10.20.37.193` – `10.20.37.254` (62 hosts).

> 🧪 **Práctica 3.1.** Calcula red, broadcast y rango de: `172.16.5.130/25`, `192.168.10.77/28`, `10.0.3.9/22`. Compruébalo con:
> ```bash
> $ sudo apt install ipcalc
> $ ipcalc 172.16.5.130/25
> ```
> También tienes una calculadora interactiva en la web complementaria.

### IPv6

IPv4 solo tiene unos 4.300 millones de direcciones y se agotaron. **IPv6** usa 128 bits, escritos en 8 grupos hexadecimales: `2001:0db8:0000:0000:0000:ff00:0042:8329`, que se abrevia `2001:db8::ff00:42:8329` (los ceros a la izquierda se omiten y un bloque de grupos de ceros se sustituye por `::`, solo una vez).

| Tipo IPv6 | Prefijo | Equivalente IPv4 |
|---|---|---|
| *Loopback* | `::1` | 127.0.0.1 |
| *Link-local* | `fe80::/10` | 169.254.x.x (pero en IPv6 **siempre** existe) |
| *Unique local* (privadas) | `fc00::/7` (en la práctica `fd00::/8`) | RFC 1918 |
| Global (públicas) | `2000::/3` | IPs públicas |
| Documentación | `2001:db8::/32` | 192.0.2.0/24 |

> ⚠️ **Cuidado — el IPv6 olvidado.** Windows y Linux tienen **IPv6 activado por defecto**, aunque «la empresa no use IPv6». Si tus firewalls y tu monitorización solo miran IPv4, un atacante puede moverse por IPv6 sin ser visto. Ataques reales como **mitm6** abusan de que Windows prefiere IPv6 y pide configuración por DHCPv6 para colocarse como servidor DNS falso. Decide conscientemente: o lo gestionas y monitorizas, o lo controlas/limitas de forma coherente.

### ICMP

**ICMP** es el protocolo de mensajes de control de IP: lo usan `ping` (*echo request/reply*) y `traceroute`, y comunica errores («destino inalcanzable», «tiempo excedido»). Bloquear **todo** ICMP rompe cosas (por ejemplo, el descubrimiento de MTU); lo correcto es **filtrarlo con criterio**. Los atacantes lo usan para reconocimiento y, a veces, para **túneles** encubiertos de datos.

### Enrutamiento

Un **router** conecta redes distintas y decide por dónde enviar cada paquete según su **tabla de rutas**. La ruta **por defecto** (`0.0.0.0/0`) es «si no sé a dónde va, mándalo al *gateway*». En Internet, los grandes operadores intercambian rutas con **BGP** (lo veremos en el capítulo 16, porque sus fallos de seguridad pueden desviar el tráfico de países enteros).

```bash
$ ip route              # tabla de rutas en Linux
$ traceroute 1.1.1.1    # ver los saltos hasta un destino
```
```powershell
PS C:\> route print
PS C:\> tracert 1.1.1.1
```

---

## 3.4 Capa 4: TCP, UDP y puertos

### Puertos

Una IP identifica un equipo; el **puerto** (número de 0 a 65535) identifica **qué servicio** dentro del equipo. Una conexión se identifica por la «tupla» **(IP origen, puerto origen, IP destino, puerto destino, protocolo)**.

| Rango | Nombre | Uso |
|---|---|---|
| 0–1023 | *Well-known* (bien conocidos) | Servicios estándar; en Linux requieren privilegios para escuchar |
| 1024–49151 | Registrados | Aplicaciones (3389 RDP, 3306 MySQL…) |
| 49152–65535 | Dinámicos / efímeros | Puertos de origen temporales de los clientes |

Los puertos que tienes que saber sin pensar (lista completa en el Apéndice C):

| Puerto | Protocolo | Servicio | Nota de seguridad |
|---|---|---|---|
| 20/21 TCP | FTP | Transferencia de ficheros | Credenciales en claro; usar SFTP |
| 22 TCP | SSH | Administración remota segura, SFTP | Fuerza bruta constante en Internet |
| 23 TCP | Telnet | Administración remota **en claro** | Prohibido en entornos modernos |
| 25 TCP | SMTP | Envío de correo entre servidores | Spam, *relays* abiertos |
| 53 UDP/TCP | DNS | Resolución de nombres | Túneles DNS, amplificación DDoS |
| 67/68 UDP | DHCP | Asignación de IPs | Servidores DHCP falsos |
| 80 TCP | HTTP | Web sin cifrar | |
| 88 TCP/UDP | Kerberos | Autenticación en Active Directory | Kerberoasting (cap. 12) |
| 123 UDP | NTP | Sincronización horaria | ¡Los logs sin hora correcta no sirven! |
| 135 TCP | MS-RPC | Llamadas a procedimiento remoto en Windows | Movimiento lateral |
| 137–139 | NetBIOS | Compartición antigua de Windows | Desactivar si es posible |
| 143 / 993 | IMAP / IMAPS | Correo | |
| 161/162 UDP | SNMP | Monitorización de dispositivos | Comunidad `public` = fuga de información |
| 389 / 636 | LDAP / LDAPS | Directorio (AD) | Exigir firma/cifrado |
| 443 TCP (y UDP para QUIC) | HTTPS | Web cifrada | La mayoría del tráfico… y del C2 malicioso |
| 445 TCP | SMB | Compartición de ficheros Windows | WannaCry, movimiento lateral. **Nunca** expuesto a Internet |
| 514 UDP | Syslog | Envío de logs | En claro; preferible TLS (6514) |
| 1433 | MS SQL Server | Base de datos | |
| 3306 | MySQL/MariaDB | Base de datos | |
| 3389 TCP/UDP | RDP | Escritorio remoto | Vía de entrada nº 1 del ransomware si se expone |
| 5985/5986 | WinRM | PowerShell remoto | Movimiento lateral |
| 8080/8443 | HTTP alternativo | Paneles de administración, proxies | |

### TCP: fiable y orientado a conexión

**TCP** garantiza que los datos llegan **completos, en orden y sin errores**: numera cada byte, confirma la recepción (ACK) y reenvía lo que se pierde. Antes de enviar datos, establece una conexión con el **saludo de tres vías** (*three-way handshake*):

![El saludo de tres vías de TCP](img/tcp-handshake.svg)

```mermaid
sequenceDiagram
    participant C as Cliente 10.0.0.5:51544
    participant S as Servidor 10.0.0.10:443
    C->>S: SYN (seq=1000) «¿Hablamos?»
    S->>C: SYN-ACK (seq=5000, ack=1001) «Vale, ¿me oyes?»
    C->>S: ACK (ack=5001) «Te oigo»
    Note over C,S: Conexión ESTABLECIDA → intercambio de datos
    C->>S: FIN «He terminado»
    S->>C: ACK + FIN
    C->>S: ACK
```

> 💡 **Analogía telefónica.** «¿Hola, me oyes?» (SYN) — «Sí, te oigo, ¿y tú a mí?» (SYN-ACK) — «Perfectamente» (ACK). Ya podéis hablar.

**Banderas (flags) TCP** que verás en Wireshark y en los IDS:

| Flag | Significado |
|---|---|
| **SYN** | Iniciar conexión |
| **ACK** | Confirmación |
| **FIN** | Finalizar ordenadamente |
| **RST** | Cortar la conexión de golpe (o «aquí no hay nadie escuchando») |
| **PSH** | Entregar los datos ya a la aplicación |
| **URG** | Datos urgentes (casi en desuso) |

> 🔍 **Detección — escaneos de puertos.** Un escaneo «SYN» (el modo por defecto de **nmap** con privilegios) envía SYN a muchos puertos: si responde SYN-ACK, el puerto está **abierto**; si responde RST, está **cerrado**; si no responde, probablemente lo **filtra** un firewall. En los logs se ve como **una IP origen tocando muchos puertos distintos en poco tiempo** (escaneo vertical) o **un puerto en muchas IPs** (escaneo horizontal, típico de gusanos y de movimiento lateral).
>
> 🔍 **Detección — SYN flood.** Un ataque de denegación de servicio que envía miles de SYN sin completar el saludo, agotando la memoria del servidor. Defensa: *SYN cookies*, protección anti-DDoS.

### UDP: rápido y sin conexión

**UDP** envía datagramas **sin saludo, sin confirmación y sin orden**. Es más rápido y ligero. Se usa en DNS, DHCP, NTP, SNMP, VoIP, videojuegos, streaming y **QUIC** (la base de HTTP/3).

| | TCP | UDP |
|---|---|---|
| Conexión | Sí (saludo de 3 vías) | No |
| Fiabilidad | Garantiza entrega y orden | «Lo envío y ojalá llegue» |
| Velocidad | Menor | Mayor |
| Ejemplos | HTTP(S), SSH, SMB, RDP, SMTP | DNS, DHCP, NTP, VoIP, QUIC |
| Riesgo típico | SYN flood, secuestro de sesión | **Suplantación de IP origen** y **ataques de amplificación** (DNS, NTP, memcached) |

> 💡 **Analogía.** TCP es una **carta certificada con acuse de recibo**. UDP es una **postal**: rápida y barata, pero no sabes si ha llegado.

---

## 3.5 Capa 7: los protocolos de aplicación esenciales

### DHCP: «dame una IP»

Al conectarte a una red, tu equipo pide automáticamente una configuración al servidor **DHCP**: IP, máscara, *gateway* y servidores DNS. Proceso **DORA**: *Discover → Offer → Request → Acknowledge*.

> ⚠️ **Riesgo.** Un **servidor DHCP falso** (*rogue DHCP*) puede entregar un *gateway* o DNS del atacante y así interceptar todo. **Defensa:** *DHCP snooping* en los switches (solo los puertos de confianza pueden responder ofertas DHCP).

### DNS: la guía telefónica de Internet

Las personas recordamos nombres (`www.ejemplo.com`); las máquinas necesitan IPs. **DNS** traduce unos a otras.

```mermaid
sequenceDiagram
    participant PC as Tu PC
    participant R as Resolver DNS<br/>(de tu empresa o ISP)
    participant Raiz as Servidor raíz (.)
    participant TLD as Servidor .com
    participant Aut as Servidor autoritativo<br/>de ejemplo.com
    PC->>R: ¿IP de www.ejemplo.com?
    R->>Raiz: ¿www.ejemplo.com?
    Raiz-->>R: Pregunta a los servidores de .com
    R->>TLD: ¿www.ejemplo.com?
    TLD-->>R: Pregunta a ns1.ejemplo.com
    R->>Aut: ¿www.ejemplo.com?
    Aut-->>R: 93.184.216.34 (TTL 3600)
    R-->>PC: 93.184.216.34 (y lo guarda en caché)
```

**Tipos de registro DNS** que usarás:

| Registro | Contenido | Uso en seguridad |
|---|---|---|
| **A** / **AAAA** | IPv4 / IPv6 de un nombre | Resolver IOCs |
| **CNAME** | Alias de otro nombre | *Subdomain takeover* si apunta a un recurso cloud borrado |
| **MX** | Servidores de correo del dominio | Análisis de phishing |
| **TXT** | Texto libre | **SPF, DKIM, DMARC** (cap. 17), verificaciones de dominio |
| **NS** | Servidores autoritativos | Secuestro de dominios |
| **PTR** | IP → nombre (inverso) | Enriquecer IPs en investigaciones |
| **SRV** | Localización de servicios | En AD: `_ldap._tcp.dc._msdcs.empresa.local` localiza los controladores de dominio |
| **SOA** | Datos de autoridad de la zona | |

```bash
$ dig www.ejemplo.com A +short
$ dig ejemplo.com MX
$ dig -x 8.8.8.8          # resolución inversa
$ dig ejemplo.com TXT     # ver SPF, DMARC…
```

![Consultas DNS con dig](capturas/dig-dns.svg)

> 📌 **Clave — DNS es oro para el defensor.** Casi todo el malware necesita resolver nombres para hablar con su servidor de control. Registrar y analizar las consultas DNS de la empresa permite detectar: dominios recién registrados, **DGA** (dominios generados por algoritmo, tipo `xk7qpz3m.biz`), **túneles DNS** (exfiltración codificada en subdominios larguísimos), y conexiones a dominios conocidos como maliciosos. Los **DNS con filtrado** (*protective DNS*) bloquean dominios maliciosos antes de que se conecte nadie.

### HTTP y HTTPS

**HTTP** es el protocolo de la web: el cliente envía una **petición** (método + ruta + cabeceras) y el servidor devuelve una **respuesta** (código de estado + cabeceras + cuerpo).

```http
GET /login HTTP/1.1
Host: intranet.empresa.com
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)
Cookie: session=8f2a…

HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Set-Cookie: session=91bd…; Secure; HttpOnly; SameSite=Strict
```

| Métodos | Uso |
|---|---|
| GET | Pedir un recurso |
| POST | Enviar datos (formularios, APIs) |
| PUT / PATCH / DELETE | Modificar / borrar (APIs REST) |
| OPTIONS / HEAD | Consultas de capacidades / solo cabeceras |

| Código | Significado | Interés en logs |
|---|---|---|
| 200 | OK | |
| 301/302 | Redirección | Cadenas de redirección de phishing |
| 401 / 403 | No autenticado / prohibido | Muchos seguidos = fuerza bruta o enumeración |
| 404 | No encontrado | Muchos seguidos = escáner buscando rutas |
| 500 | Error del servidor | Posibles intentos de explotación |

**HTTPS** es HTTP dentro de un túnel **TLS** (cap. 4), que cifra y autentica al servidor con un certificado. Hoy más del 90 % del tráfico web es HTTPS, lo que protege a los usuarios… y también **oculta el tráfico malicioso** a los dispositivos de red. Por eso las empresas usan técnicas como la inspección TLS en el proxy, el análisis de metadatos (SNI, huellas **JA3/JA4**) y la visibilidad en el endpoint (EDR).

### Otros protocolos que verás

| Protocolo | Para qué | Riesgo / nota |
|---|---|---|
| **SMB** (445) | Ficheros e impresoras en Windows | Desactivar **SMBv1**; exigir firma; nunca a Internet |
| **RDP** (3389) | Escritorio remoto | Solo detrás de VPN/pasarela con MFA; NLA activado |
| **SSH** (22) | Administración remota cifrada | Autenticación por clave, sin login de root |
| **LDAP** (389/636) | Consultas a directorios | Exigir firma y LDAPS |
| **Kerberos** (88) | Autenticación en AD | Cap. 11 y 12 |
| **NTP** (123) | Hora | Hora sincronizada en **todos** los sistemas: imprescindible para correlacionar logs |
| **SNMP** (161) | Monitorizar dispositivos | Usar SNMPv3 con autenticación y cifrado |
| **Syslog** (514) | Envío de logs | Preferir TLS |
| **SMTP/IMAP/POP3** | Correo | Cap. 17 |

---

## 3.6 Dispositivos de red y dónde se colocan

| Dispositivo | Capa | Función | Rol en seguridad |
|---|---|---|---|
| **Hub** (obsoleto) | 1 | Repite todo a todos | Cualquiera ve todo el tráfico |
| **Switch** | 2 (o 3) | Conmuta tramas por MAC | VLAN, 802.1X, port security, *mirror/SPAN* para monitorizar |
| **Router** | 3 | Enruta entre redes | ACL básicas, NAT |
| **Firewall** | 3–4 (y 7 los NGFW) | Permite o bloquea tráfico según reglas | Control principal de segmentación |
| **NGFW** (Next-Gen Firewall) | 3–7 | Firewall + identificación de aplicaciones, IPS, filtrado URL, inspección TLS | Palo Alto, Fortinet, Check Point, Cisco FTD… |
| **Proxy** | 7 | Intermediario para la navegación | Filtrado web, inspección, logs de navegación |
| **Balanceador de carga** | 4/7 | Reparte tráfico entre servidores | Terminación TLS, a veces WAF |
| **WAF** | 7 | Firewall específico para aplicaciones web | Bloquea inyecciones SQL, XSS… (cap. 17) |
| **IDS / IPS** | 3–7 | Detecta (IDS) o bloquea (IPS) ataques en el tráfico | Suricata, Snort, Zeek (cap. 14) |
| **Punto de acceso Wi-Fi** | 1–2 | Conexión inalámbrica | WPA3, 802.1X (cap. 15) |
| **Concentrador VPN** | 3 | Túneles cifrados de acceso remoto | Objetivo prioritario de atacantes (cap. 15) |

![Red típica de una pyme](img/red-tipica.svg)

---

## 3.7 Comandos de red imprescindibles

### Linux

| Comando | Para qué |
|---|---|
| `ip a` (o `ip addr`) | Ver interfaces e IPs |
| `ip route` | Tabla de rutas |
| `ip neigh` | Caché ARP |
| `ss -tulpn` | **Puertos en escucha** y el proceso que los usa (sustituye a `netstat`) |
| `ss -tnp state established` | Conexiones activas |
| `ping -c 4 host` | Conectividad básica (ICMP) |
| `traceroute` / `tracepath` / `mtr` | Saltos hasta un destino |
| `dig` / `host` / `nslookup` | Consultas DNS |
| `curl -v https://…` | Peticiones HTTP con detalle |
| `nc -zv host puerto` | Probar si un puerto TCP está abierto |
| `tcpdump -i eth0` | Capturar tráfico (cap. 14) |
| `nmap` | Descubrir equipos y puertos (**solo en tu red/laboratorio**) |
| `whois` | Propietario de un dominio o IP |

### Windows (CMD y PowerShell)

| Comando | Para qué |
|---|---|
| `ipconfig /all` | Interfaces, IPs, DNS, MAC |
| `ipconfig /displaydns` | Caché DNS (útil en forense: ¿qué dominios se resolvieron?) |
| `netstat -ano` | Conexiones y puertos con PID |
| `Get-NetTCPConnection -State Listen` | Puertos en escucha (PowerShell) |
| `Test-NetConnection host -Port 443` | Probar conectividad a un puerto |
| `Resolve-DnsName ejemplo.com -Type MX` | Consultas DNS |
| `tracert`, `pathping` | Ruta |
| `arp -a` | Caché ARP |
| `route print` | Rutas |
| `netsh advfirewall show allprofiles` | Estado del firewall |

![Puertos en escucha con ss](capturas/ss-tulpn.svg)

> 🔍 **Detección — la pregunta de oro.** Ante un equipo sospechoso, una de las primeras cosas que harás es ver **qué escucha** (`ss -tulpn` / `Get-NetTCPConnection -State Listen`) y **con quién habla** (`ss -tnp` / `netstat -ano`). Un proceso desconocido escuchando en un puerto alto, o una conexión establecida con una IP extranjera desde un servidor que no debería navegar, son pistas de primer orden.

---

## 3.8 Juntándolo todo: ¿qué pasa cuando escribes una URL?

Es una pregunta clásica de entrevista. Respuesta resumida para `https://www.ejemplo.com`:

1. El navegador mira su **caché**; si no tiene la IP, pregunta al **resolver DNS** (que puede preguntar a raíz → `.com` → autoritativo).
2. Obtiene la IP, por ejemplo `93.184.216.34`. Como no está en la red local, enviará el paquete al **gateway**; para ello necesita su MAC → **ARP**.
3. **Saludo TCP** de tres vías con el puerto 443 (o QUIC sobre UDP 443 en HTTP/3).
4. **Saludo TLS**: el servidor presenta su certificado, el navegador lo valida, acuerdan claves de sesión (cap. 4).
5. El navegador envía la **petición HTTP** (`GET /`), cifrada.
6. El tráfico sale por el **NAT** del router con la IP pública, atraviesa routers del ISP e Internet (**BGP**).
7. El servidor responde; el navegador descarga HTML, CSS, JS e imágenes (muchas peticiones más) y **renderiza** la página.

Y en cada paso, un defensor puede observar algo: logs del DNS, del proxy, del firewall, del IDS, del EDR…

---

## 3.9 Práctica integrada

> 🧪 **Práctica 3.2 — Tu red al microscopio.**
> 1. Ejecuta `ip a` (o `ipconfig /all`). Anota tu IP, máscara, gateway, DNS y MAC. ¿Tu IP es privada? ¿De qué rango?
> 2. Mira tu IP pública con `curl ifconfig.me`. ¿Por qué es distinta? (NAT).
> 3. Ejecuta `ss -tulpn` (o `Get-NetTCPConnection -State Listen`). ¿Qué servicios escuchan? ¿En `0.0.0.0` o en `127.0.0.1`? ¿Qué diferencia hay?
> 4. Ejecuta `traceroute 1.1.1.1` y cuenta los saltos.
> 5. Ejecuta `dig gmail.com MX` y `dig _dmarc.gmail.com TXT`.

> 🧪 **Práctica 3.3 — Escaneo en tu laboratorio.** En la red aislada del laboratorio (cap. 6), escanea tu máquina víctima con:
> ```bash
> $ sudo nmap -sS -sV -O 10.10.0.20
> ```
> Luego, en la víctima, revisa los logs del firewall o una captura con `tcpdump` y observa **cómo se ve el escaneo desde el lado defensivo**.

## Resumen

- Las redes funcionan por **capas** (OSI 7, TCP/IP 4); cada una encapsula a la superior.
- **MAC** (capa 2, red local), **IP** (capa 3, entre redes), **puertos** (capa 4, servicio).
- Domina el **subnetting**: `/24` = 254 hosts, `/26` = 62, `/30` = 2.
- **TCP** = fiable con saludo SYN/SYN-ACK/ACK; **UDP** = rápido sin conexión.
- Protocolos clave: **ARP** (sin autenticación → spoofing), **DHCP** (DORA), **DNS** (oro para detección), **HTTP/HTTPS**, **SMB**, **RDP**, **SSH**, **Kerberos**, **LDAP**.
- No olvides **IPv6** ni la **sincronización horaria (NTP)**.
- Comandos base: `ip a`, `ss -tulpn`, `dig`, `curl`, `traceroute`, `ipconfig`, `netstat -ano`, `Test-NetConnection`.

## Autoevaluación

1. ¿En qué capa OSI trabaja un switch? ¿Y un router? ¿Y un WAF?
2. ¿Cuántos hosts útiles tiene una `/27`? ¿Cuál es la red de `192.168.50.100/27`?
3. Explica el saludo de tres vías de TCP con tus palabras.
4. ¿Por qué ARP permite ataques *Man-in-the-Middle*?
5. ¿Qué indica que un servicio escuche en `0.0.0.0:3306`? ¿Es un riesgo?
6. ¿Por qué el puerto 445 nunca debe estar expuesto a Internet?
7. Nombra tres formas en que el DNS ayuda a detectar malware.
8. ¿Para qué sirve `169.254.169.254` en la nube?

<details>
<summary><strong>Soluciones</strong></summary>

1. Switch: capa 2 (los switches L3 también enrutan). Router: capa 3. WAF: capa 7.
2. 30 hosts. Bloques de 32: 96–127 → red `192.168.50.96`, broadcast `.127`, hosts `.97`–`.126`.
3. El cliente pide conexión (SYN), el servidor acepta y pide confirmación (SYN-ACK), el cliente confirma (ACK).
4. Porque no autentica las respuestas: cualquiera puede afirmar ser el dueño de una IP (por ejemplo, el *gateway*) y recibir el tráfico de otros.
5. Que la base de datos MySQL acepta conexiones por todas las interfaces de red, no solo localmente. Es un riesgo si no está filtrada por firewall; lo ideal suele ser `127.0.0.1` o una interfaz interna concreta.
6. SMB ha tenido vulnerabilidades críticas «gusanables» (EternalBlue/WannaCry) y permite fuerza bruta y fugas de información.
7. Detectando dominios maliciosos conocidos, dominios generados por algoritmo (DGA), dominios recién registrados y túneles DNS por consultas anómalamente largas o frecuentes.
8. Es el servicio de metadatos de la instancia: proporciona configuración y **credenciales temporales**. Por eso es objetivo de ataques SSRF (cap. 18–19).
</details>

## Referencias

- CompTIA Network+ N10-009 *Exam Objectives*.
- Cisco Networking Academy, *Networking Essentials* (gratuito).
- Kurose & Ross, *Computer Networking: A Top-Down Approach*.
- RFC 791 (IPv4), RFC 8200 (IPv6), RFC 9293 (TCP), RFC 768 (UDP), RFC 1918, RFC 5737, RFC 1034/1035 (DNS).
- Julia Evans, *Networking! ACK!* (zine ilustrado).
