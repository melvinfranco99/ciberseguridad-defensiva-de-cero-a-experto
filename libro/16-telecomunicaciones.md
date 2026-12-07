# Capítulo 16. Telecomunicaciones: operadores, VoIP, móvil, BGP, DNS y OT

**Nivel:** 🟠 Avanzado · **Tiempo estimado:** 12 horas · **Certificaciones relacionadas:** GSMA/3GPP (formación de seguridad móvil), CCNP/CCIE Security, GICSP y GRID (OT), ISA/IEC 62443 Cybersecurity Specialist, CISSP

## Lo que aprenderás

- Cómo está construida la red de un **operador de telecomunicaciones** y qué la hace especial en seguridad.
- **Redes móviles** de 2G a 5G: arquitectura, debilidades históricas (IMSI catchers, **SS7**, **Diameter**, **GTP**) y mejoras de **5G** (SUCI, SBA, *network slicing*).
- **SIM swapping** y por qué el SMS no es un buen segundo factor.
- **VoIP/SIP**: fraude de llamadas, escuchas, *vishing* y su defensa (SBC, TLS/SRTP, STIR/SHAKEN).
- **BGP**: cómo funciona Internet entre operadores, **secuestros de rutas** y su defensa (**RPKI**, filtrado, MANRS).
- **DNS** a nivel de Internet: envenenamiento, secuestro de dominios, **DNSSEC**, DoH/DoT.
- **DDoS** a gran escala.
- **Tecnología operacional (OT/ICS)**: modelo Purdue, protocolos industriales, IEC 62443.
- Normativa específica del sector en Europa y España.

> 💡 **Analogía.** Si la red de una empresa es un edificio, la red de un operador es **el sistema de carreteras, autopistas, aeropuertos y servicio postal de un país**. Si alguien manipula las señales de una autopista (BGP), desvía el tráfico de millones de personas; si controla una oficina de correos central (núcleo móvil, sistemas de interceptación legal), puede leer o redirigir correspondencia de cualquiera.

---

## 16.1 La red de un operador

| Dominio | Qué incluye | Riesgos característicos |
|---|---|---|
| **Acceso** | Fibra (FTTH, GPON), cobre (xDSL), cable (DOCSIS), radio (estaciones base 4G/5G), satélite | Acceso físico a armarios y antenas, routers de cliente (CPE) vulnerables |
| **Transporte / backbone** | Enlaces de fibra, MPLS, routers de núcleo | Manipulación de enrutamiento, escuchas en fibra |
| **Núcleo móvil** | EPC (4G), 5GC (5G), HLR/HSS/UDM (bases de abonados) | Abusos de señalización (SS7/Diameter/GTP), acceso a datos de abonados |
| **Interconexión** | Peering, tránsito IP (BGP), interconexión de voz (SS7/SIP), roaming (IPX/GRX) | Confianza implícita entre operadores: secuestros BGP, ataques de señalización |
| **Servicios** | Voz (IMS/VoLTE), SMS, DNS, correo, TV, nube, IoT | Fraude, *spoofing*, DDoS |
| **OSS/BSS** | Sistemas de operación y negocio (provisión, facturación, CRM) | Robo de datos de clientes, SIM swapping, fraude |
| **Interceptación legal (LI)** | Sistemas para cumplir órdenes judiciales de escucha | Objetivo de espionaje estatal (Salt Typhoon, 2024) |
| **Gestión** | Plataformas de gestión de red (NMS), acceso de proveedores | Acceso privilegiado a toda la red |

> 📌 **Clave.** El caso **Salt Typhoon** (revelado en 2024) mostró a un grupo estatal con acceso prolongado a **varios grandes operadores** de EE. UU. y otros países, incluidos los sistemas de interceptación legal. Vectores: equipos de red sin parchear, credenciales robadas, configuraciones débiles. Las recomendaciones de CISA/NSA/FBI (*Enhanced Visibility and Hardening Guidance for Communications Infrastructure*) se centran en lo que viste en el capítulo 13: **bastionado del plano de gestión, parches, registro centralizado de equipos de red, segmentación y MFA**.

---

## 16.2 Redes móviles: de 2G a 5G

![Arquitectura simplificada de una red móvil 4G/5G](img/red-movil.svg)

```mermaid
flowchart LR
    UE[📱 Terminal<br/>UE + SIM/eSIM] -- radio --> RAN[📡 Red de acceso<br/>eNodeB 4G / gNodeB 5G]
    RAN --> CORE["🏢 Núcleo<br/>4G: EPC (MME, SGW, PGW, HSS)<br/>5G: 5GC (AMF, SMF, UPF, AUSF, UDM)"]
    CORE --> INET((Internet))
    CORE --> IMS[☎️ IMS<br/>VoLTE / VoNR]
    CORE <-->|"señalización de<br/>roaming e interconexión<br/>SS7 · Diameter · GTP · HTTP/2 (SEPP)"| OTROS[🌍 Otros operadores]
```

### Debilidades por generación

| Generación | Autenticación | Problemas conocidos |
|---|---|---|
| **2G (GSM)** | **Solo la red autentica al móvil**, no al revés | **Estaciones base falsas** (*IMSI catchers*, «Stingray»): el móvil se conecta a una antena falsa; cifrados A5/1 (roto) y A5/2 (roto); ataques de *downgrade* a 2G |
| **3G (UMTS)** | Autenticación **mutua** (AKA) | Mejor, pero ataques de *downgrade* a 2G siguen siendo posibles |
| **4G (LTE)** | AKA mutua, mejores cifrados | El **IMSI** (identificador del abonado) aún se puede enviar en claro en ciertos casos; ataques de rastreo y *downgrade*; señalización **Diameter** heredando problemas de SS7 |
| **5G** | **5G-AKA / EAP-AKA'**, **SUCI** (el identificador permanente **SUPI** viaja **cifrado** con la clave pública del operador), núcleo basado en servicios (**SBA**, APIs HTTP/2 con TLS y OAuth2), **SEPP** para proteger la interconexión | Superficie nueva: APIs, **virtualización/nube** (NFV, contenedores), *network slicing*; en despliegues **NSA** (*Non-Standalone*), el núcleo sigue siendo 4G |

> 💡 **Analogía del IMSI catcher.** Es como un **falso buzón de correos** colocado en la calle: tu móvil «echa la carta» en el buzón más cercano y con más señal sin comprobar que sea oficial (en 2G). El 5G obliga a sellar el sobre con el candado del operador (SUCI), así que el buzón falso ya no puede leer tu nombre.

**Defensa del usuario/empresa:** desactivar 2G en los móviles corporativos cuando el sistema lo permita (Android 12+ y iOS en *Modo de bloqueo*), usar comunicaciones cifradas de extremo a extremo (Signal, WhatsApp, Teams/FaceTime con E2E) para información sensible, y gestión de dispositivos móviles (MDM).

### Señalización: SS7, Diameter y GTP

Los operadores intercambian mensajes de **señalización** para gestionar llamadas, SMS, *roaming* y datos. Estos protocolos nacieron en un «club cerrado» de operadores que confiaban entre sí:

| Protocolo | Generación | Abusos documentados |
|---|---|---|
| **SS7** (MAP) | 2G/3G | **Localizar** un móvil, **interceptar SMS** (incluidos códigos de verificación bancarios y de MFA), desviar llamadas, fraude |
| **Diameter** | 4G | Similares: localización, denegación de servicio, fraude |
| **GTP** (*GPRS Tunneling Protocol*) | 2G–5G | Secuestro de sesiones de datos, fraude, DoS en el plano de datos |

**Defensa del operador:** **firewalls de señalización** SS7/Diameter/GTP, filtrado por categorías según las guías **GSMA FS.11 (SS7)**, **FS.19 (Diameter)**, **FS.20 (GTP)**, monitorización de anomalías (un abonado en España «aparece» de repente en otro continente), **SEPP** en 5G, compartir inteligencia vía **GSMA T-ISAC**.

### SIM swapping

El atacante convence (o soborna) al operador para **duplicar tu SIM** a su nombre, recibiendo tus llamadas y **SMS de verificación**. Con eso resetea contraseñas de banca, correo y criptomonedas.

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| Pérdida repentina de cobertura en el móvil de la víctima | **No usar SMS como MFA** para cuentas críticas: usar apps de autenticación, **FIDO2/passkeys** |
| Alertas del banco sobre «nuevo dispositivo» | Operador: **verificación reforzada** para duplicados/portabilidades, PIN de cliente, avisos al titular, retrasos de seguridad |
| | En España, la normativa del sector ha reforzado la verificación de identidad para duplicados de SIM |

> 📌 **Clave.** El NIST (SP 800-63B) considera el SMS un autenticador **«restringido»**. Para una empresa: el SMS es mejor que nada, pero **no** para administradores ni accesos sensibles.

---

## 16.3 VoIP y telefonía empresarial

La telefonía moderna usa **VoIP**: **SIP** (señalización: establecer, modificar y terminar llamadas; UDP/TCP 5060, TLS 5061) y **RTP** (la voz en sí, puertos UDP dinámicos). Las empresas usan centralitas IP (Asterisk/FreePBX, 3CX, Cisco CUCM), **SIP trunks** con el operador y plataformas en la nube (Teams Phone, Zoom Phone, Webex).

| Amenaza | Descripción | Defensa |
|---|---|---|
| **Fraude de llamadas** (*toll fraud*, IRSF) | Atacantes comprometen la centralita (contraseñas débiles de extensiones SIP) y hacen miles de llamadas a números de tarificación internacional: facturas de decenas de miles de euros en un fin de semana | Contraseñas robustas por extensión, **fail2ban** para SIP, bloquear destinos internacionales no necesarios, límites de gasto y alertas con el operador, no exponer la centralita a Internet |
| **Escuchas** | RTP en claro capturable en la red | **SRTP** (voz cifrada) + **SIP sobre TLS**; VLAN de voz separada |
| **Escaneo y fuerza bruta SIP** | Bots buscando centralitas en Internet | **SBC** (*Session Border Controller*) delante de la centralita, listas de acceso por IP del operador |
| **Suplantación del número llamante** (*caller ID spoofing*) | Base del *vishing* («llamo de su banco» con el número real del banco) | **STIR/SHAKEN** (firma de llamadas, obligatorio en EE. UU. y Canadá); en España se han aprobado medidas contra llamadas con numeración suplantada |
| **DoS** | Inundación SIP | SBC, limitación de tasa |
| **Vishing con voz clonada (IA)** | Suplantación de directivos por teléfono | Procedimientos de verificación por otro canal, palabras clave internas |
| **Vulnerabilidades del software** | Caso **3CX** (2023): cadena de suministro | Gestión de parches, EDR en servidores de telefonía |

```bash
# Analizar tráfico SIP en tiempo real en tu laboratorio (sngrep muestra los diálogos SIP como diagramas)
$ sudo sngrep -d eth0 port 5060
# Wireshark: Telefonía → Llamadas VoIP → reproducir el audio RTP (¡demostración de por qué hay que usar SRTP!)
```

---

## 16.4 BGP: el sistema de rutas de Internet

Internet es una red de **~75.000 Sistemas Autónomos (AS)**: redes de operadores, grandes empresas, universidades, proveedores de nube, cada uno identificado por un **ASN** (p. ej., AS3352 Telefónica España, AS15169 Google). Los AS se anuncian entre sí qué bloques de IP (**prefijos**) pueden alcanzar mediante **BGP** (*Border Gateway Protocol*).

> 💡 **Analogía.** BGP es un sistema de **carteles de carretera** que cada ciudad coloca diciendo «a Madrid, por aquí». Las demás ciudades **se fían** del cartel. Si una ciudad pone un cartel falso («a Madrid, por aquí» cuando no es verdad), los coches se desvían hacia ella. Eso es un **secuestro de BGP**.

![Secuestro de BGP: un anuncio más específico desvía el tráfico](img/bgp-hijack.svg)

### Incidentes BGP

| Tipo | Descripción | Casos |
|---|---|---|
| **Secuestro de prefijo** (*prefix hijack*) | Un AS anuncia prefijos que no son suyos (a menudo **más específicos**, que siempre ganan) | **Pakistan Telecom vs. YouTube** (2008); **MyEtherWallet** (2018): secuestro de las IPs del DNS de Amazon Route 53 para robar criptomonedas |
| **Fuga de rutas** (*route leak*) | Un AS reanuncia rutas que no debería (por error) | Caídas de grandes servicios (Cloudflare, Google) por fugas de pequeños operadores |
| **Retirada de rutas** | Un AS deja de anunciar sus rutas | **Facebook (2021)**: un cambio de configuración retiró sus rutas, incluidas las de sus DNS; caída global de 6 horas |

### Defensas

| Medida | Qué hace |
|---|---|
| **IRR y filtrado de prefijos** | Los operadores registran sus rutas en bases de datos (RIPE, RADB) y **filtran** lo que aceptan de sus clientes |
| **RPKI** (*Resource Public Key Infrastructure*) | El titular de un bloque de IP crea un **ROA** firmado criptográficamente: «el prefijo 198.51.100.0/24 solo puede originarlo el AS64500, con longitud máxima /24» |
| **ROV** (*Route Origin Validation*) | Los routers **rechazan** anuncios **inválidos** según RPKI. Más de la mitad de las rutas de Internet ya tienen ROA y los grandes operadores aplican ROV |
| **ASPA** y **BGPsec** | Validan también el **camino** de AS (en despliegue) |
| **MANRS** | Iniciativa de buenas prácticas para operadores: filtrado, anti-spoofing, coordinación, validación |
| **Monitorización** | Alertas si alguien anuncia tus prefijos: **Cloudflare Radar Route Leak Detection**, BGPalerter, RIPEstat, BGPStream |

```bash
# ¿Qué AS origina una IP? ¿Tiene ROA válido?
$ whois -h whois.cymru.com " -v 1.1.1.1"
$ curl -s "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=1.1.0.0/24" | jq '.data.status'
"valid"
# Validador RPKI local (Routinator, de NLnet Labs)
$ routinator vrps --format json | jq '.roas | length'
```

> 📌 **Para una empresa:** si tienes tu propio bloque de IP y AS, **crea ROA** en el portal de tu RIR (RIPE NCC en Europa) y monitoriza tus prefijos. Si no, pregunta a tus proveedores si aplican **ROV** y **filtrado MANRS**.

---

## 16.5 DNS a escala de Internet

Ya conoces DNS (cap. 3). A nivel global, sus amenazas son:

| Ataque | Descripción | Defensa |
|---|---|---|
| **Envenenamiento de caché** | Inyectar respuestas falsas en un resolver (ataque **Kaminsky**, 2008; variantes como **SAD DNS**) | Puertos de origen aleatorios, **DNSSEC** |
| **Secuestro de dominio** | Robar la cuenta del **registrador** y cambiar los servidores NS (campaña **Sea Turtle**, **DNSpionage**) | **MFA en el registrador**, **Registry Lock**, alertas de cambios, monitorizar NS y certificados (CT) |
| **Subdomain takeover** | Un CNAME apunta a un recurso cloud **ya borrado**; el atacante lo reclama y sirve contenido en tu subdominio | Inventario de DNS, limpiar registros huérfanos |
| **Amplificación DDoS** | Resolvers abiertos responden con mucho más tráfico que la petición | No tener resolvers abiertos; *Response Rate Limiting* |
| **Túneles DNS / DGA** | C2 y exfiltración | Cap. 14 |
| **Espionaje del DNS** | Consultas DNS en claro revelan la navegación | **DoT** (DNS sobre TLS, 853) y **DoH** (DNS sobre HTTPS, 443) |

### DNSSEC

**DNSSEC** añade **firmas digitales** a los registros DNS: el resolver valida una **cadena de confianza** desde la raíz (`.`) hasta el dominio (`.es` → `ejemplo.es`). Garantiza **autenticidad e integridad** de las respuestas (no confidencialidad).

```bash
$ dig +dnssec ejemplo.es A
$ delv @1.1.1.1 cloudflare.com A          # valida DNSSEC y dice "; fully validated"
$ dig +short cloudflare.com DS            # registro DS en la zona padre (.com)
```

> ⚠️ **DoH en la empresa: espada de doble filo.** DoH protege la privacidad del usuario, pero si los navegadores o el malware lo usan hacia resolvers externos, **pierdes la visibilidad y el filtrado DNS** corporativo. Configura los navegadores corporativos para usar tu resolver (o tu DoH interno) y bloquea DoH/DoT a resolvers públicos no autorizados.

---

## 16.6 DDoS a escala de operador

Los mayores ataques DDoS registrados superan **varios Tbps** y **cientos de millones de peticiones por segundo** (por ejemplo, ataques que abusan de **HTTP/2 Rapid Reset**, 2023, o de grandes botnets de dispositivos IoT). Defensas en capas:

1. **Capacidad y redes de mitigación** del proveedor (scrubbing centers, anycast): Cloudflare, Akamai, AWS Shield Advanced, Azure DDoS Protection, servicios anti-DDoS de los operadores.
2. **RTBH** (*Remotely Triggered Black Hole*) y **BGP FlowSpec** para descartar tráfico en el borde del operador.
3. **Filtrado anti-spoofing** (**BCP 38**): los operadores no deberían dejar salir paquetes con IP de origen falsificada.
4. **Capa 7**: WAF, limitación de tasa, retos (CAPTCHA/JS), caché.
5. **Plan de respuesta DDoS** con contactos del proveedor y umbrales definidos **antes** del ataque.

---

## 16.7 Tecnología operacional (OT) y sistemas industriales (ICS)

La **OT** (*Operational Technology*) controla procesos físicos: electricidad, agua, gas, fábricas, transporte, edificios. Muchos operadores de telecomunicaciones y casi todas las infraestructuras críticas tienen OT.

| | IT | OT |
|---|---|---|
| Prioridad | **C**onfidencialidad → I → A | **Seguridad física de las personas** y **Disponibilidad** → I → C |
| Vida útil | 3–5 años | **15–30 años** |
| Parches | Mensuales | Raros (requieren paradas planificadas, certificaciones) |
| Protocolos | TCP/IP modernos | **Modbus, DNP3, S7, EtherNet/IP, IEC 60870-5-104, IEC 61850, OPC UA**… a menudo **sin autenticación ni cifrado** |
| Equipos | Servidores, PC | **PLC**, **RTU**, **HMI**, SCADA, historiadores |
| Escaneo activo | Habitual | **Peligroso**: un escaneo puede colgar un PLC antiguo |

### Modelo Purdue (simplificado)

```mermaid
flowchart TB
    L5["Nivel 5 · Empresa / Internet"] --- L4["Nivel 4 · Red corporativa IT (ERP, correo)"]
    L4 --- DMZ["Nivel 3.5 · DMZ industrial<br/>(historiador réplica, saltos, parches)"]
    DMZ --- L3["Nivel 3 · Operaciones de planta<br/>(SCADA, historiador)"]
    L3 --- L2["Nivel 2 · Supervisión<br/>(HMI, estaciones de ingeniería)"]
    L2 --- L1["Nivel 1 · Control<br/>(PLC, RTU)"]
    L1 --- L0["Nivel 0 · Proceso físico<br/>(sensores, actuadores, válvulas)"]
    style DMZ fill:#fde68a
```

> 📌 **Clave.** **Ningún tráfico debe ir directamente de IT (nivel 4) a la red de control (niveles 0–3)**: todo pasa por la **DMZ industrial** con firewalls y, en lo más crítico, **diodos de datos** (solo permiten tráfico en un sentido).

### Ataques a OT que hay que conocer

| Caso | Año | Qué pasó |
|---|---|---|
| **Stuxnet** | 2010 | Gusano que saboteó centrifugadoras de enriquecimiento de uranio manipulando PLC Siemens mientras mostraba valores normales al operador |
| **Ucrania (BlackEnergy, Industroyer)** | 2015, 2016 | Apagones provocados por atacantes que controlaron remotamente subestaciones eléctricas |
| **TRITON/TRISIS** | 2017 | Malware dirigido a **sistemas instrumentados de seguridad** (SIS) de una petroquímica: diseñado para poder causar daños físicos |
| **Colonial Pipeline** | 2021 | Ransomware en **IT** obligó a parar la **OT** por precaución (falta de segmentación y de confianza) |
| **Ataques a PLC Unitronics** | 2023 | Hacktivistas manipularon PLC expuestos a Internet con contraseña por defecto en instalaciones de agua |
| **FrostyGoop** | 2024 | Malware que usó Modbus TCP para dejar sin calefacción a cientos de edificios en Ucrania |

### Defensa de OT

| Medida | Detalle |
|---|---|
| **Inventario pasivo** | Herramientas que escuchan el tráfico (Nozomi, Claroty, Dragos, Microsoft Defender for IoT, **Malcolm**, **GRASSMARLIN**) sin escanear |
| **Segmentación** según Purdue / **zonas y conductos** de **IEC 62443** | DMZ industrial, firewalls industriales con inspección de protocolos OT |
| **Acceso remoto** controlado | Nada de TeamViewer directo a una HMI; acceso a través de la DMZ, con MFA, aprobado y grabado |
| **Nada expuesto a Internet** | Busca tus activos en Shodan/Censys como haría un atacante |
| **Monitorización específica** (NSM industrial) | Detectar comandos de escritura/programación a PLC fuera de ventanas de mantenimiento |
| **Gestión de cambios y copias** de la lógica de los PLC | Para detectar manipulaciones y recuperar |
| **Planes de respuesta** con ingeniería y seguridad física | La respuesta a incidentes OT se coordina con los responsables del proceso |
| Marcos: **ISA/IEC 62443**, **NIST SP 800-82r3**, **NERC CIP** (sector eléctrico de Norteamérica), MITRE **ATT&CK for ICS** | |

---

## 16.8 Normativa y marcos del sector

| Marco | Ámbito |
|---|---|
| **NIS2** | Las **infraestructuras digitales** y proveedores de comunicaciones electrónicas son entidades esenciales (cap. 5) |
| **ENISA 5G Toolbox** y **EU 5G Security Risk Assessment** | Medidas para redes 5G, incluidos los proveedores de alto riesgo |
| **España: Ley 11/2022 General de Telecomunicaciones** | Obligaciones de seguridad e integridad de las redes; notificación de incidentes |
| **España: Real Decreto-ley 7/2022** (seguridad de redes 5G) y su desarrollo | Esquema Nacional de Seguridad de redes y servicios 5G; evaluación de proveedores |
| **GSMA FS.xx** (FS.11, FS.19, FS.20, FS.31 *Baseline Security Controls*, NESAS) | Guías y esquemas de seguridad del sector móvil |
| **3GPP TS 33.501** | Arquitectura de seguridad de 5G |
| **Ley PIC** (Ley 8/2011 de protección de infraestructuras críticas) y **CNPIC** | Infraestructuras críticas en España |

## 16.9 Práctica integrada

> 🧪 **Práctica 16.1 — Tu huella en Internet.** Para una organización pública (o la tuya, con permiso):
> 1. Averigua sus **ASN** y prefijos (`whois`, `bgp.he.net`, RIPEstat).
> 2. Comprueba si sus prefijos tienen **ROA** válidos.
> 3. Comprueba si su dominio tiene **DNSSEC** (`delv`), qué **NS** usa y si el registrador ofrece *Registry Lock*.
> 4. Revisa sus certificados en **crt.sh** y busca subdominios con CNAME a servicios cloud: ¿alguno apunta a un recurso inexistente (*takeover*)?

> 🧪 **Práctica 16.2 — VoIP en el laboratorio.** Instala **Asterisk** (o FreePBX) en una VM, crea dos extensiones y llama entre dos *softphones*. Captura con Wireshark y reproduce el audio (*Telefonía → Llamadas VoIP*). Después activa **TLS + SRTP** y comprueba que ya no se puede reproducir. Configura **fail2ban** para Asterisk y simula intentos fallidos de registro.

> 🧪 **Práctica 16.3 — OT sin riesgos.** Analiza los PCAP industriales públicos (por ejemplo, de los repositorios de *ICS-pcap* o del simulador **GRFICSv2**) con Wireshark y Zeek (con el plugin ICSNPP de CISA/INL): identifica lecturas y **escrituras Modbus**, sus direcciones y valores.

## Resumen

- Los operadores son **infraestructura crítica**: su seguridad abarca acceso, transporte, núcleo, interconexión, OSS/BSS e interceptación legal.
- Redes móviles: 2G sin autenticación de la red (IMSI catchers); **SS7/Diameter/GTP** permiten localizar e interceptar SMS → firewalls de señalización; **5G** mejora (SUCI, SBA, SEPP) pero añade superficie.
- **El SMS no es un buen segundo factor** (SIM swapping, SS7).
- VoIP: **fraude de llamadas**, escuchas, spoofing → SBC, TLS/SRTP, límites, STIR/SHAKEN.
- **BGP** se basa en la confianza: secuestros y fugas → **RPKI/ROV**, filtrado, **MANRS**, monitorización.
- **DNS**: secuestro de dominios y envenenamiento → **Registry Lock, MFA en el registrador, DNSSEC**; DoH con criterio.
- **OT/ICS**: prioridad a la seguridad física y la disponibilidad; **Purdue/IEC 62443**, inventario pasivo, DMZ industrial, nada expuesto.

## Autoevaluación

1. ¿Por qué los IMSI catchers funcionan especialmente bien contra 2G?
2. ¿Qué es el SUCI en 5G y qué problema resuelve?
3. ¿Qué técnica permite a un atacante recibir tus SMS sin tocar tu teléfono?
4. ¿Qué hace un ROA y qué hace ROV?
5. ¿Por qué un anuncio BGP más específico (/24) gana a uno menos específico (/22)?
6. ¿Qué medida protege mejor un dominio frente al secuestro en el registrador?
7. ¿Por qué no se debe escanear activamente una red OT sin planificación?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque en 2G solo la red autentica al móvil; el móvil no verifica que la antena sea legítima.
2. Es el identificador permanente del abonado (SUPI) cifrado con la clave pública del operador; evita que se capture el identificador en claro por radio (rastreo e IMSI catchers).
3. **SIM swapping** (duplicado fraudulento de la SIM) o abuso de la señalización **SS7**.
4. Un ROA es una autorización firmada que indica qué AS puede originar un prefijo y con qué longitud máxima; ROV es la validación en los routers que descarta los anuncios inválidos según esos ROA.
5. Porque los routers eligen la ruta con el **prefijo más largo** (*longest prefix match*), independientemente de otros atributos.
6. **MFA** en la cuenta del registrador + **Registry Lock** (bloqueo a nivel del registro que exige verificación manual para cambios).
7. Porque muchos dispositivos industriales antiguos pueden bloquearse o comportarse de forma impredecible ante tráfico inesperado, afectando a procesos físicos y a la seguridad de las personas.
</details>

## Referencias

- GSMA, *FS.11 SS7 Interconnect Security Monitoring*, *FS.19*, *FS.20*, *FS.31*.
- 3GPP TS 33.501, *Security architecture and procedures for 5G System*.
- ENISA, *5G Threat Landscape* y *EU Toolbox for 5G Security*.
- CISA/NSA/FBI, *Enhanced Visibility and Hardening Guidance for Communications Infrastructure* (2024).
- MANRS: <https://www.manrs.org> · RIPE NCC, documentación RPKI.
- NIST SP 800-82r3 (*Guide to OT Security*); ISA/IEC 62443; MITRE ATT&CK for ICS.
- Robert M. Lee (Dragos), *The ICS Cyber Kill Chain*; SANS ICS (GICSP, GRID).
