# Capítulo 13. Arquitectura de red segura

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 10 horas · **Certificaciones relacionadas:** Network+, Security+, CCNA/CCNP Security, PCNSA/PCNSE (Palo Alto), NSE 4 / FCP (Fortinet), CISSP (dominio 4), GSEC

## Lo que aprenderás

- Cómo diseñar una red **segmentada** por zonas de confianza: DMZ, usuarios, servidores, gestión, OT, invitados.
- **Firewalls**: con y sin estado, NGFW, reglas bien escritas, revisión de reglas.
- **VLAN, ACL, microsegmentación** y *east-west*.
- Seguridad de switches: **802.1X/NAC**, *port security*, **DHCP snooping**, **DAI**, protección STP.
- Bastionado de **routers y switches**: plano de gestión, control y datos.
- **Proxies**, filtrado web y DNS protector.
- **Zero Trust Network Access (ZTNA)** y **SASE**.
- Cómo **documentar** y **auditar** una red.

> 💡 **Analogía.** Una red plana (todos los equipos en la misma red sin barreras) es un **edificio diáfano**: si un ladrón entra por una ventana, puede llegar a cualquier mesa. Una red segmentada es un edificio con **plantas, puertas con control de acceso y vigilantes en cada pasillo**: el ladrón que entra por la ventana del almacén no puede llegar a la sala del servidor.

---

## 13.1 Principios de diseño

1. **Segmentar por función y nivel de confianza** (no por organigrama).
2. **Denegar por defecto** entre zonas; permitir solo los flujos necesarios y documentados.
3. **Separar la gestión** (administración de equipos) del tráfico de producción.
4. **Controlar el tráfico este-oeste** (entre servidores, entre estaciones), no solo el norte-sur (hacia/desde Internet).
5. **Visibilidad**: cada frontera debe registrar y poder ser monitorizada.
6. **Asumir la brecha**: diseña para que el compromiso de una zona no se propague.

### Zonas típicas

![Arquitectura de red segmentada por zonas](img/red-zonas.svg)

| Zona | Contiene | Nivel de confianza | Reglas típicas |
|---|---|---|---|
| **Internet** | Todo lo externo | Ninguno | Solo hacia la DMZ los servicios publicados |
| **DMZ externa** | Web pública, proxy inverso, pasarela de correo, VPN | Bajo | Desde Internet solo a puertos publicados; hacia interno **solo** a servicios concretos (p. ej., web → API en 443) |
| **Usuarios** (VLAN por planta/departamento) | Estaciones de trabajo | Bajo–medio | Salida a Internet vía proxy; a servidores solo los puertos de las aplicaciones; **no entre estaciones** |
| **Servidores** (subzonas: apps, bases de datos, ficheros) | Aplicaciones internas | Medio–alto | Solo desde las zonas que los consumen; las BBDD solo desde sus servidores de aplicación |
| **Tier 0 / identidad** | DC, AD CS, PAM | Máximo | Solo los puertos de AD desde clientes; administración solo desde PAW |
| **Gestión** (*out-of-band*) | Interfaces de administración (iLO/iDRAC, switches, firewalls, hipervisores) | Máximo | Solo desde la red de administración / bastión |
| **Seguridad** | SIEM, colectores, escáneres, backups | Alto | Entradas de logs; salidas controladas |
| **Copias de seguridad** | Servidores y repositorios de backup | Máximo | Aislados; credenciales separadas del dominio |
| **Invitados / BYOD** | Visitantes, móviles personales | Ninguno | Solo Internet, aislamiento de clientes |
| **IoT / OT** | Cámaras, impresoras, climatización, sistemas industriales | Variable (a menudo vulnerables) | Aislados; solo hacia sus controladores (cap. 16) |

---

## 13.2 Firewalls

### Tipos

| Tipo | Capa | Cómo decide | Ejemplo |
|---|---|---|---|
| **Filtro de paquetes sin estado** | 3–4 | Cada paquete aislado por IP/puerto | ACL de router |
| **Con estado** (*stateful*) | 3–4 | Recuerda las conexiones; permite el retorno automáticamente | iptables/nftables, ASA clásico |
| **Proxy / pasarela de aplicación** | 7 | Termina la conexión y la rehace, entendiendo el protocolo | Proxy web, WAF |
| **NGFW** | 3–7 | Con estado + **identificación de aplicaciones** (App-ID), **usuarios** (User-ID), IPS, filtrado URL, antimalware, inspección TLS, sandbox | Palo Alto, Fortinet FortiGate, Check Point, Cisco Secure Firewall, Sophos… |
| **Firewall de host** | Host | Por proceso/aplicación | Windows Defender Firewall, nftables |
| **Firewall en la nube** | 3–7 | Grupos de seguridad, firewalls gestionados | AWS Security Groups/Network Firewall, Azure NSG/Azure Firewall |

### Anatomía de una buena regla

| Campo | Ejemplo bien hecho | Mal hecho |
|---|---|---|
| Origen | `VLAN_USUARIOS` (10.20.0.0/16) | `any` |
| Destino | `SRV-ERP01` (10.30.5.10) | `any` |
| Servicio / aplicación | `tcp/443` o App-ID `sap` | `any` |
| Acción | Permitir | |
| Registro | Activado | Desactivado |
| Descripción | «ERP para usuarios – Ticket CHG-1234 – Dueño: J. Ruiz – Revisión: 2027-06» | (vacío) |

Reglas de oro:

- **Orden**: los firewalls evalúan de arriba abajo y aplican **la primera coincidencia**. Lo específico arriba, lo general abajo, y al final una **regla de denegación explícita con registro** (*cleanup rule*).
- **Nada de `any any any`** salvo la regla final de denegación.
- Cada regla con **dueño, justificación y fecha de revisión**.
- **Revisión periódica** (al menos anual): reglas sin coincidencias (*hit count* = 0), duplicadas, sombreadas (que nunca se alcanzan porque otra anterior las cubre), demasiado permisivas.
- **Filtrado de salida**: los servidores no deben poder salir a Internet libremente; las estaciones, a través del proxy.
- Bloquear tráfico a/desde **IPs y dominios maliciosos** (listas de inteligencia) y países sin relación de negocio, si procede.

> 🔍 **Detección.** Los logs del firewall son una fuente esencial para el SOC: escaneos internos (una estación tocando cientos de IPs en el puerto 445), conexiones a puertos inusuales, picos de tráfico saliente (exfiltración), conexiones a IPs de C2 conocidas, **tráfico denegado** desde servidores (a menudo, el primer síntoma de un servidor comprometido intentando hablar con su C2).

---

## 13.3 VLAN, ACL y microsegmentación

### VLAN y enrutamiento entre VLAN

Las VLAN (cap. 3) separan dominios de difusión. Pero **separar en VLAN no basta**: si el switch de núcleo enruta entre todas las VLAN sin filtros, la separación es solo cosmética. El tráfico entre VLAN debe pasar por un **firewall** (o por ACL en el switch L3 como mínimo).

```mermaid
flowchart LR
    U[VLAN 20 Usuarios] -->|todo pasa por| FW{{Firewall interno}}
    S[VLAN 30 Servidores] --> FW
    D[VLAN 40 Bases de datos] --> FW
    G[VLAN 99 Gestión] --> FW
    FW -->|regla: 20 → 30 tcp/443 ✔| S
    FW -->|regla: 20 → 40 ✘| D
```

### Microsegmentación

Lleva la segmentación al nivel de **cada carga de trabajo**: cada servidor o contenedor tiene su propio «perímetro» y solo habla con quien debe, aunque estén en la misma VLAN. Se implementa con firewalls de host gestionados centralmente, **agentes de microsegmentación** (Illumio, Akamai Guardicore), *NSX* en VMware, *Security Groups* en la nube o **Network Policies** en Kubernetes.

> 💡 **Analogía.** La segmentación por VLAN pone puertas entre **plantas**; la microsegmentación pone cerradura en **cada despacho**.

### Proceso para segmentar una red existente (sin romper nada)

1. **Inventariar** activos y **mapear flujos reales** (NetFlow, logs del firewall, herramientas de dependencias).
2. Agrupar en zonas y definir la **matriz de flujos** permitidos.
3. Desplegar las reglas en **modo «permitir y registrar»** (o *monitor*) y comparar con la matriz.
4. Activar la **denegación** por fases, empezando por lo más crítico (Tier 0, backups, gestión).
5. Mantener: cada nuevo flujo requiere solicitud de cambio.

---

## 13.4 Seguridad de la capa 2: switches

| Amenaza | Ataque | Contramedida en el switch |
|---|---|---|
| Equipo no autorizado conectado a un punto de red | Cualquier cosa | **802.1X** (NAC): el puerto no da acceso hasta autenticar el dispositivo (certificado o credenciales) contra un servidor **RADIUS** (Cisco ISE, Aruba ClearPass, FortiNAC, Microsoft NPS, FreeRADIUS). Para dispositivos sin 802.1X: **MAB** + perfilado y VLAN restringida |
| Inundación de la tabla CAM | *MAC flooding* (el switch actúa como hub) | **Port security**: máximo de MAC por puerto |
| Servidor DHCP falso | *Rogue DHCP* | **DHCP snooping**: solo puertos de confianza responden DHCP |
| Envenenamiento ARP | MitM | **Dynamic ARP Inspection (DAI)** (usa la tabla de DHCP snooping) |
| Suplantación de IP | *IP spoofing* | **IP Source Guard** |
| Saltar de VLAN | *VLAN hopping* (doble etiquetado, *switch spoofing*) | Desactivar DTP (`switchport nonegotiate`), puertos de acceso fijos, VLAN nativa sin uso |
| Manipular el árbol de expansión | *STP attacks* | **BPDU Guard**, **Root Guard** |
| Router IPv6 falso | *Rogue RA*, mitm6 | **RA Guard**, DHCPv6 Guard |
| Puertos sin uso | Conexión física | **Apagados** y en una VLAN «aparcamiento» |

Ejemplo de configuración de un puerto de acceso en un switch Cisco IOS:

```
interface GigabitEthernet1/0/10
 description PUESTO-PLANTA2-ROSETA-210
 switchport mode access
 switchport access vlan 20
 switchport nonegotiate
 switchport port-security
 switchport port-security maximum 2
 switchport port-security violation restrict
 spanning-tree portfast
 spanning-tree bpduguard enable
 ip arp inspection limit rate 15
 authentication port-control auto
 dot1x pae authenticator
!
ip dhcp snooping
ip dhcp snooping vlan 20,30
ip arp inspection vlan 20,30
interface GigabitEthernet1/0/48
 description UPLINK-NUCLEO
 ip dhcp snooping trust
 ip arp inspection trust
```

---

## 13.5 Bastionado de equipos de red

Los routers, switches, firewalls y concentradores VPN son objetivos prioritarios de grupos avanzados (Volt Typhoon, Salt Typhoon y campañas contra Cisco, Fortinet, Ivanti, Palo Alto, Citrix…): suelen **no tener EDR**, pocos lo monitorizan y dan acceso privilegiado a todo el tráfico.

Se piensa en tres **planos**:

| Plano | Qué es | Medidas |
|---|---|---|
| **Gestión** | Cómo se administra el equipo | Solo **SSH v2**/HTTPS desde la **red de gestión**; nada de Telnet/HTTP/SNMPv1-2c; **AAA** centralizado (TACACS+/RADIUS) con MFA y **registro de comandos**; cuentas locales de emergencia con contraseña en caja fuerte; banners legales; tiempo de inactividad; **NTP** autenticado; **syslog** remoto; copias de configuración y control de cambios |
| **Control** | Protocolos que el equipo usa para funcionar (enrutamiento, STP…) | **Autenticación de protocolos de enrutamiento** (OSPF/BGP con claves), *Control Plane Policing* (CoPP), filtrar quién puede hablar con el plano de control |
| **Datos** | El tráfico que atraviesa el equipo | ACL, anti-spoofing (uRPF), filtrado de bogons |

Y además:

- **Firmware actualizado**: suscríbete a los avisos de seguridad del fabricante y a **CISA KEV**. Los equipos perimetrales (VPN SSL, firewalls) se explotan **días** después de publicarse una vulnerabilidad.
- **Desactivar servicios** no usados (HTTP server, CDP/LLDP hacia el exterior, Smart Install en Cisco, servicios de descubrimiento).
- **Integridad**: verificar hashes del firmware, usar las herramientas de comprobación de integridad del fabricante tras avisos de compromiso.
- **Interfaces de administración** de firewalls/VPN **nunca expuestas a Internet**.
- Guías: **CIS Benchmarks** para Cisco/Juniper/Palo Alto/Fortinet, **NSA Network Infrastructure Security Guide**, **CCN-STIC** de electrónica de red.

```
! Cisco IOS: endurecimiento básico del plano de gestión
no ip http server
no ip http secure-server
no service pad
service password-encryption
login block-for 120 attempts 5 within 60
ip ssh version 2
ip ssh time-out 60
aaa new-model
aaa authentication login default group tacacs+ local
aaa accounting commands 15 default start-stop group tacacs+
access-list 99 permit 10.10.99.0 0.0.0.255
line vty 0 15
 access-class 99 in
 transport input ssh
 exec-timeout 10 0
logging host 10.10.0.50
ntp server 10.10.0.1 key 1
```

---

## 13.6 Proxies, filtrado web y DNS protector

| Control | Función | Ejemplos |
|---|---|---|
| **Proxy web / SWG** (*Secure Web Gateway*) | Toda la navegación pasa por él: filtrado por categorías, reputación, antimalware, inspección TLS, DLP, **logs de navegación** | Squid, Zscaler, Netskope, Palo Alto Prisma Access, Cisco Umbrella SIG, Forcepoint |
| **DNS protector** (*Protective DNS*) | Bloquea la resolución de dominios maliciosos, nuevos o de categorías peligrosas | Cisco Umbrella, Cloudflare Gateway, Quad9, Infoblox, DNS de los NGFW; en España, servicios del CCN para el sector público |
| **Sandboxing** | Ejecuta descargas en un entorno aislado antes de entregarlas | Integrado en NGFW/SWG |
| **Aislamiento del navegador** (*RBI*) | La página se ejecuta en un contenedor remoto; al usuario solo le llega el «dibujo» | Para categorías de riesgo |

> 📌 **Clave.** Forzar que **todo** el DNS salga por tus resolvers (bloqueando el puerto 53 y DoH/DoT hacia resolvers externos desde los equipos) te da **visibilidad y control**: el malware que intenta usar su propio DNS se delata.

---

## 13.7 Zero Trust en la red: ZTNA y SASE

El modelo de «castillo y foso» (perímetro fuerte, interior confiable) no encaja con usuarios teletrabajando, aplicaciones en la nube y proveedores conectados. **Zero Trust** (NIST SP 800-207) propone:

- Ningún acceso implícito por estar «dentro» de la red.
- Cada acceso se decide por **identidad + estado del dispositivo + contexto**, con el **mínimo privilegio**, y se reevalúa continuamente.
- Acceso **a aplicaciones**, no a redes.

```mermaid
flowchart LR
    U[👤 Usuario + 💻 dispositivo] --> PEP{"Punto de aplicación<br/>de políticas<br/>(conector ZTNA / proxy)"}
    PEP <--> PDP[🧠 Motor de decisión<br/>identidad · MFA · postura del<br/>dispositivo · riesgo · ubicación]
    PDP <--> SIG[Señales: IdP, EDR, MDM,<br/>CTI, UEBA]
    PEP -->|solo esta app| APP1[App ERP]
    PEP -.✘ sin acceso a la red.-> NET[(Resto de la red)]
```

| Concepto | Qué es |
|---|---|
| **ZTNA** (*Zero Trust Network Access*) | Sustituye (o complementa) a la VPN: el usuario se conecta a **aplicaciones concretas** a través de un broker, sin acceso de red completo. Ejemplos: Zscaler Private Access, Cloudflare Access, Microsoft Entra Private Access, Netskope Private Access, Palo Alto Prisma Access |
| **SASE** (*Secure Access Service Edge*) | Convergencia en la nube de red (SD-WAN) y seguridad (SWG, CASB, ZTNA, FWaaS) |
| **SSE** (*Security Service Edge*) | La parte de seguridad de SASE (SWG + CASB + ZTNA) |
| **CASB** | Control del uso de aplicaciones SaaS (shadow IT, DLP en la nube) |

> ⚠️ **Zero Trust no es un producto** que se compra; es una estrategia que se implanta por fases (identidad → dispositivos → aplicaciones → datos → red). CISA publica un *Zero Trust Maturity Model* útil para medir el avance (cap. 33).

---

## 13.8 Documentar y auditar la red

Un defensor no puede proteger lo que no conoce. Documentación mínima:

- **Diagrama** de red lógico (zonas, VLAN, subredes, firewalls) y físico.
- **Inventario** de equipos de red con versión de firmware.
- **Matriz de flujos** permitidos entre zonas.
- **Base de reglas** de firewall con dueño y justificación.
- **Direccionamiento IP** (IPAM).
- Configuraciones respaldadas y bajo **control de versiones** (Oxidized, RANCID, Git).

Herramientas de auditoría:

| Herramienta | Uso |
|---|---|
| **nmap** | Verificar desde cada zona qué puede alcanzar realmente (prueba de segmentación) |
| **Nipper** (Titania), **Batfish** (open source) | Análisis de configuraciones de red y reglas de firewall |
| **Herramientas de gestión de políticas** (Tufin, AlgoSec, FireMon) | Optimización y cumplimiento de reglas |
| **NetFlow/IPFIX + analizador** | Ver los flujos reales |

```bash
# Prueba de segmentación desde la VLAN de usuarios: ¿llego a la VLAN de gestión o a las BBDD?
$ sudo nmap -sS -Pn -p 22,23,80,443,445,3389,1433,3306,5432,5985,8443 10.10.99.0/24 10.40.0.0/24 -oA seg_usuarios
```

![Prueba de segmentación con nmap](capturas/nmap-segmentacion.svg)

> 🧪 **Práctica 13.1 — Segmenta tu laboratorio.** En OPNsense crea dos redes adicionales: `SERVIDORES` (10.10.1.0/24) y `GESTION` (10.10.99.0/24). Mueve SRV-LNX01 a SERVIDORES. Crea reglas para que desde la LAN de usuarios solo se alcance SRV-LNX01 en 443 y nada de GESTION. Verifica con `nmap` desde WS01 y desde ATK01, y revisa los **logs del firewall**. Después, desde ATK01 intenta un escaneo de la red de servidores y observa cómo se ve en los logs (y si Suricata de OPNsense lo alerta).

> 🧪 **Práctica 13.2 — Revisión de reglas.** Exporta las reglas de tu OPNsense (o usa un conjunto de ejemplo) y clasifícalas: ¿cuáles son demasiado permisivas? ¿cuáles no tienen descripción? ¿cuáles no registran? Propón una versión corregida.

## Resumen

- Segmenta por **zonas de confianza**, con **denegación por defecto** y flujos documentados.
- Controla el tráfico **este-oeste**, no solo el perimetral; la **microsegmentación** lleva el control a cada carga.
- **Reglas de firewall** específicas, con registro, dueño y revisión; regla final de denegación con registro.
- En los switches: **802.1X**, port security, **DHCP snooping**, **DAI**, BPDU/RA Guard.
- Bastiona los **equipos de red** en sus tres planos (gestión, control, datos) y **parchea el perímetro** con urgencia.
- **Proxy + DNS protector** dan control y visibilidad de la salida.
- **ZTNA/SASE** materializan Zero Trust: acceso a aplicaciones según identidad, dispositivo y contexto.

## Autoevaluación

1. ¿Por qué no basta con separar en VLAN?
2. Escribe una regla de firewall correcta para que los usuarios accedan a una web interna.
3. ¿Qué protege el DHCP snooping y qué otra función depende de él?
4. Nombra tres medidas del plano de gestión de un router.
5. ¿Qué diferencia hay entre una VPN tradicional y ZTNA?
6. ¿Por qué es útil obligar a que todo el DNS pase por tus resolvers?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque si el enrutamiento entre VLAN no está filtrado (firewall o ACL), los equipos de distintas VLAN siguen pudiendo comunicarse libremente.
2. Origen: red de usuarios; destino: IP del servidor web; servicio: tcp/443 (o la aplicación); acción: permitir; registro: sí; descripción con dueño, ticket y fecha de revisión.
3. Impide servidores DHCP falsos (solo los puertos de confianza responden DHCP) y construye la tabla de asociaciones IP-MAC que usan **Dynamic ARP Inspection** e IP Source Guard.
4. Acceso solo por SSH v2 desde la red de gestión (ACL en VTY), AAA centralizado con registro de comandos, syslog remoto y NTP, desactivar HTTP/Telnet/SNMPv1-2c, banners.
5. La VPN tradicional da acceso a la red (o a amplias subredes); ZTNA da acceso solo a aplicaciones concretas, tras evaluar identidad, dispositivo y contexto, y sin exponer la red.
6. Porque permite registrar y filtrar todas las resoluciones (bloqueando dominios maliciosos) y detectar el malware que intenta usar su propio DNS.
</details>

## Referencias

- NIST SP 800-207, *Zero Trust Architecture*; CISA, *Zero Trust Maturity Model v2*.
- NSA, *Network Infrastructure Security Guide*.
- CIS Benchmarks para Cisco IOS, Palo Alto, FortiGate, etc.
- CCN-STIC 6xx (configuración segura de electrónica de red y cortafuegos).
- PCI DSS v4.0 (requisitos de segmentación, aplicables como buena práctica general).
