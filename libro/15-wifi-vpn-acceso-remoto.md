# Capítulo 15. Wi-Fi, VPN y acceso remoto

**Nivel:** 🟡 Intermedio · **Tiempo estimado:** 8 horas · **Certificaciones relacionadas:** Network+, Security+, CWSP (Certified Wireless Security Professional), CCNP Security, CISSP (dominio 4)

## Lo que aprenderás

- Cómo funciona el **Wi-Fi** (802.11) y su evolución de seguridad: WEP → WPA → **WPA2** → **WPA3**.
- **WPA2/3-Personal** frente a **WPA2/3-Enterprise (802.1X/EAP)**, y por qué la empresa debe usar Enterprise con **EAP-TLS**.
- Ataques Wi-Fi: **Evil Twin**, captura de *handshakes*, desautenticación, KRACK, WPS… y sus defensas (WIDS/WIPS).
- **VPN**: IPsec/IKEv2, SSL/TLS VPN, **WireGuard**; *split tunneling*; por qué los concentradores VPN son el objetivo favorito de los atacantes.
- **Acceso remoto seguro**: RDP, SSH, pasarelas, bastiones, herramientas de acceso remoto (RMM) y **ZTNA**.
- Seguridad de **Bluetooth** y redes de invitados.

---

## 15.1 Wi-Fi en cinco minutos

El Wi-Fi (estándares **IEEE 802.11**) transmite por radio en las bandas de **2,4 GHz**, **5 GHz** y **6 GHz** (Wi-Fi 6E/7). Conceptos:

| Término | Significado |
|---|---|
| **SSID** | Nombre de la red |
| **BSSID** | MAC del punto de acceso (AP) |
| **Beacon** | Anuncio periódico del AP («aquí estoy, soy la red X») |
| **Probe request** | El cliente pregunta «¿está la red X?» (revela redes conocidas del dispositivo) |
| **Asociación / autenticación** | Unirse a la red |
| **4-way handshake** | Intercambio de 4 mensajes que deriva las claves de cifrado de la sesión (WPA2/3) |
| **Controladora WLAN** | Gestiona de forma centralizada muchos AP |

> 💡 **Analogía.** El Wi-Fi es como hablar a gritos en una plaza: **todo el mundo puede oírte**. La seguridad Wi-Fi consiste en hablar en un idioma que solo entiendan los autorizados (cifrado) y en asegurarse de que hablas con quien crees (autenticación).

---

## 15.2 Evolución de la seguridad Wi-Fi

| Protocolo | Año | Cifrado | Estado |
|---|---|---|---|
| Red abierta | — | Ninguno | ❌ Todo en claro (salvo **OWE / Enhanced Open**, ver abajo) |
| **WEP** | 1997 | RC4 con IV de 24 bits | ❌ Roto en minutos |
| **WPA** (TKIP) | 2003 | RC4 + TKIP | ❌ Obsoleto |
| **WPA2** | 2004 | **AES-CCMP** | ✅ Aceptable (Personal: depende de la contraseña) |
| **WPA3** | 2018 | AES-CCMP/GCMP, **SAE**, PMF obligatorio | ✅ Recomendado |

### WPA2/WPA3 Personal vs. Enterprise

| | **Personal** (PSK / SAE) | **Enterprise** (802.1X / EAP) |
|---|---|---|
| Autenticación | Una **contraseña compartida** para todos | **Credenciales individuales** (certificado o usuario) contra un servidor **RADIUS** |
| Revocar a una persona | Cambiar la contraseña a todos | Deshabilitar su cuenta/certificado |
| Riesgo con WPA2-PSK | Captura del *handshake* → **crackeo offline** de la contraseña | No aplica de la misma forma |
| WPA3 | **SAE** (*Dragonfly*): resiste el crackeo offline y da *forward secrecy* | Modo **WPA3-Enterprise 192-bit** para entornos muy sensibles |
| Uso | Hogar, pequeñas oficinas | **Empresas** |

### Métodos EAP en WPA-Enterprise

| Método | Cómo se autentica el cliente | Seguridad |
|---|---|---|
| **EAP-TLS** | **Certificado** de cliente (y del servidor) | ✅ **El más seguro**: sin contraseñas que robar; ideal con PKI e Intune/GPO |
| **PEAP-MSCHAPv2** | Usuario y contraseña dentro de un túnel TLS | ⚠️ Vulnerable si el cliente **no valida el certificado del servidor** RADIUS (Evil Twin roba el hash MSCHAPv2, crackeable) |
| **EAP-TTLS** | Similar a PEAP | ⚠️ Igual: validar el servidor |
| **EAP-FAST**, **TEAP** | Túneles con credenciales | TEAP permite encadenar máquina + usuario |

> 📌 **Clave.** Si usas PEAP, **configura por GPO/Intune** que los clientes **validen el certificado del servidor RADIUS** (CA concreta y nombre del servidor) y no permitan al usuario aceptar certificados nuevos. Mejor aún: **migra a EAP-TLS**.

### Otras funciones importantes

- **PMF / 802.11w** (*Protected Management Frames*): protege las tramas de gestión y evita los ataques de **desautenticación**. Obligatorio en WPA3.
- **OWE** (*Opportunistic Wireless Encryption*, «Wi-Fi Enhanced Open»): cifrado en redes abiertas (cafeterías, invitados) sin contraseña.
- **WPS** (*Wi-Fi Protected Setup*): el método del PIN es vulnerable a fuerza bruta (Reaver/Pixie Dust). **Desactivar.**

---

## 15.3 Ataques Wi-Fi y defensas

| Ataque | Cómo funciona | Defensa |
|---|---|---|
| **Captura del handshake / PMKID** (WPA2-PSK) | El atacante captura el saludo de 4 vías (o el PMKID del AP) y prueba contraseñas offline | Contraseñas de 20+ caracteres aleatorias; **WPA3-SAE**; mejor aún, Enterprise |
| **Desautenticación** | Envía tramas de «desconexión» falsas para expulsar clientes (y capturar el handshake al reconectar, o forzarles a un Evil Twin) | **PMF (802.11w)**, WPA3 |
| **Evil Twin / Rogue AP** | Un AP falso con el mismo SSID (más potencia) para que los clientes se conecten a él; portales cautivos falsos para robar credenciales | **WIDS/WIPS**, EAP-TLS con validación de servidor, formación, VPN/ZTNA siempre activa |
| **AP no autorizado** (*rogue*) conectado a la red cableada | Un empleado conecta un router doméstico → puerta trasera | **802.1X en los switches**, WIPS, inventario |
| **KRACK** (2017) | Reinstalación de claves en el 4-way handshake | Parches en clientes y AP |
| **FragAttacks** (2021) | Fallos de diseño e implementación en la fragmentación/agregación | Parches |
| **Ataque a WPS** | Fuerza bruta del PIN | Desactivar WPS |
| **Karma / MANA** | El AP falso responde «sí» a cualquier *probe request* | Que los dispositivos no se conecten automáticamente a redes abiertas; WIPS |
| **Interferencia (jamming)** | Saturar la radio | Detección por WIPS; redundancia cableada para lo crítico |

> 🔍 **Detección — WIDS/WIPS.** Los sistemas de detección/prevención de intrusiones inalámbricas (integrados en controladoras de Cisco, Aruba, Juniper Mist, Fortinet, Ubiquiti…) detectan **AP no autorizados**, **Evil Twins** (mismo SSID, BSSID desconocido), **inundaciones de desautenticación** y clientes conectándose a redes no corporativas. En tu laboratorio, puedes observar estos ataques con **Kismet** o **Wireshark** en modo monitor con un adaptador USB compatible.

### Diseño de Wi-Fi corporativo seguro

| SSID | Seguridad | Red | Acceso |
|---|---|---|---|
| `EMPRESA` | WPA3-Enterprise (o WPA2/3 transición), **EAP-TLS** con certificados de máquina/usuario | VLAN corporativa (con NAC asignando VLAN según el rol) | Recursos internos según el rol |
| `EMPRESA-IoT` | WPA3-Personal/WPA2-PSK con **iPSK** o **DPSK** (clave por dispositivo) | VLAN IoT aislada | Solo sus servidores |
| `EMPRESA-INVITADOS` | OWE o portal cautivo con registro | VLAN de invitados | **Solo Internet**, **aislamiento de clientes**, limitación de ancho de banda |

Además: AP gestionados con firmware actualizado, interfaces de gestión en la red de gestión, potencia ajustada para no «regalar» cobertura al parking, y logs de la controladora y del RADIUS hacia el SIEM.

---

## 15.4 VPN

Una **VPN** (*Virtual Private Network*) crea un **túnel cifrado** sobre una red insegura (Internet). Dos usos principales:

- **Sitio a sitio**: une redes de oficinas o la red local con la nube.
- **Acceso remoto**: conecta a un usuario (teletrabajo) con la red corporativa.

```mermaid
flowchart LR
    subgraph Casa["🏠 Teletrabajo"]
      P[💻 Portátil + cliente VPN]
    end
    subgraph INET["Internet"]
      T{{Túnel cifrado}}
    end
    subgraph Empresa["🏢 Empresa"]
      C[🧱 Concentrador VPN<br/>+ MFA] --> FW[Firewall interno] --> R[(Recursos<br/>según el perfil)]
    end
    P == IPsec / TLS / WireGuard ==> T ==> C
```

### Tecnologías

| Tecnología | Capa | Características | Uso típico |
|---|---|---|---|
| **IPsec** (IKEv2, ESP) | 3 | Estándar, robusto, complejo de configurar; usa UDP 500/4500 | Sitio a sitio; acceso remoto nativo (Windows/macOS/iOS) |
| **SSL/TLS VPN** | 4–7 | Funciona sobre HTTPS (443), atraviesa casi cualquier firewall; portal web | Acceso remoto (FortiClient, GlobalProtect, AnyConnect/Secure Client, Ivanti, Citrix) |
| **WireGuard** | 3 | Moderno, minimalista (~4.000 líneas), criptografía actual fija (Curve25519, ChaCha20-Poly1305), muy rápido | Acceso remoto, sitio a sitio, soluciones *mesh* (Tailscale, Netbird) |
| **OpenVPN** | 4 | Open source, flexible, basado en TLS | Acceso remoto |

Ejemplo de WireGuard (laboratorio):

```ini
# /etc/wireguard/wg0.conf  (servidor)
[Interface]
Address = 10.200.0.1/24
ListenPort = 51820
PrivateKey = <clave_privada_servidor>

[Peer]   # portátil de agarcia
PublicKey = <clave_publica_cliente>
AllowedIPs = 10.200.0.2/32
```
```bash
$ wg genkey | tee privada.key | wg pubkey > publica.key
$ sudo wg-quick up wg0 && sudo wg show
```

### Split tunneling

| Modo | Qué pasa | Seguridad |
|---|---|---|
| **Túnel completo** (*full tunnel*) | Todo el tráfico del portátil pasa por la empresa | Más control (el tráfico a Internet pasa por el proxy corporativo) pero más carga |
| **Split tunnel** | Solo el tráfico corporativo va por la VPN; Internet sale directo | Menos carga; requiere protección en el propio endpoint (EDR, SWG en la nube, DNS protector) |

### Por qué las VPN son el objetivo número uno

Los concentradores VPN y firewalls perimetrales están **expuestos a Internet**, dan acceso a la red interna y suelen **no tener EDR**. En los últimos años se han explotado masivamente vulnerabilidades críticas en productos de Fortinet, Ivanti (Connect Secure/Pulse), Citrix (NetScaler, *Citrix Bleed*), Palo Alto (GlobalProtect), Cisco (ASA/FTD), SonicWall, Check Point… muchas veces como **0-day** por grupos estatales y de ransomware.

> 🛡️ **Defensa de la VPN.**
> - **MFA obligatorio**, idealmente resistente a phishing (certificado de dispositivo + FIDO2/passkey o aplicación con *number matching*).
> - **Parchear en horas/días** las vulnerabilidades críticas (seguir **CISA KEV** y avisos del fabricante); tener un procedimiento de emergencia.
> - **Certificado de máquina** además del usuario: solo dispositivos corporativos.
> - **Sin cuentas locales** genéricas; integración con el IdP; desactivar cuentas de ex-empleados de inmediato.
> - **Perfiles de acceso mínimos** (no acceso a toda la red); segmentar al usuario VPN.
> - **Interfaz de administración** no expuesta a Internet.
> - **Logs al SIEM**: inicios de sesión (país, hora, dispositivo), fallos, cambios de configuración; alertas de «viaje imposible» y de acceso desde VPS/hosting/anonimizadores.
> - Tras una vulnerabilidad explotada: aplicar las **herramientas de comprobación de integridad** del fabricante, revisar persistencia y **rotar credenciales** (los atacantes suelen robar sesiones y configuraciones).
> - Valorar **ZTNA** como sustituto o complemento (cap. 13).

---

## 15.5 Acceso remoto a servidores y equipos

| Método | Riesgos | Buenas prácticas |
|---|---|---|
| **RDP** | Fuerza bruta, explotación (BlueKeep), robo de credenciales en el destino | **Nunca expuesto a Internet**; detrás de VPN/ZTNA o **RD Gateway** con MFA; NLA; *Restricted Admin*/*Remote Credential Guard*; restringir por firewall a la red de administración |
| **SSH** | Fuerza bruta, claves robadas | Solo claves (FIDO2), **bastión** (*jump host*) con MFA y registro de sesiones, certificados SSH |
| **Herramientas RMM / acceso remoto** (TeamViewer, AnyDesk, ScreenConnect, Splashtop, Atera…) | Muy usadas por atacantes para persistencia (T1219) y en estafas de soporte técnico | **Inventario y lista de permitidas**: una sola herramienta corporativa, con SSO+MFA; **bloquear** el resto (App Control, DNS, firewall); alertar ante su instalación |
| **Acceso de proveedores** | Proveedores con acceso permanente comprometidos (cadena de suministro) | Acceso **temporal** y aprobado, a través de **PAM** con grabación de sesión (cap. 33) |
| **Consolas fuera de banda** (iLO, iDRAC, IPMI) | Vulnerabilidades graves, credenciales por defecto | Red de gestión aislada, firmware actualizado, nunca a Internet |

### Bastión / servidor de salto con grabación

```mermaid
flowchart LR
    A[👩‍💻 Administrador<br/>desde PAW] -->|SSO + MFA| B[🛡️ Bastión / PAM<br/>Apache Guacamole, Teleport,<br/>CyberArk PSM, Azure Bastion]
    B -->|graba la sesión<br/>credencial inyectada| S1[🖥️ Servidor 1]
    B --> S2[🖥️ Servidor 2]
    B --> S3[🗄️ Router / switch]
    B -->|logs + vídeo| SIEM[(SIEM)]
```

> 🔍 **Detección — acceso remoto.**
> - Instalación de herramientas RMM no autorizadas (nombres de servicio/ejecutable, dominios `*.anydesk.com`, `*.screenconnect.com`, etc.).
> - RDP (4624 tipo 10, eventos 1149 de *TerminalServices-RemoteConnectionManager*) desde IPs no esperadas o fuera de horario.
> - Conexiones SSH desde fuera del bastión.
> - Accesos VPN desde ASN de *hosting*/VPS o anonimizadores, «viaje imposible», o el mismo usuario con dos sesiones desde países distintos.

---

## 15.6 Bluetooth y otras tecnologías inalámbricas

| Tecnología | Riesgos | Medidas |
|---|---|---|
| **Bluetooth / BLE** | BlueBorne (2017), BLUFFS, rastreo de dispositivos, emparejamientos no autorizados | Actualizar, desactivar cuando no se use, no aceptar emparejamientos desconocidos, desactivar en servidores |
| **NFC / RFID** (tarjetas de acceso) | Clonado de tarjetas de baja frecuencia (125 kHz) | Tarjetas con criptografía (MIFARE DESFire EV2/EV3, iCLASS SE/Seos) |
| **Redes móviles** | Ver capítulo 16 | |
| **Zigbee / LoRaWAN / IoT** | Claves por defecto, cifrado débil | Segmentación, gestión de claves |

## 15.7 Práctica integrada

> 🧪 **Práctica 15.1 — Wi-Fi Enterprise en el laboratorio.** Si tienes un AP compatible con WPA2/3-Enterprise:
> 1. Instala **FreeRADIUS** (o el rol **NPS** en Windows Server) y una CA (AD CS en DC01).
> 2. Configura **EAP-TLS**: emite certificados de usuario/equipo por *autoenrollment* (GPO).
> 3. Crea la política de red Wi-Fi por GPO: validar el certificado del servidor y la CA.
> 4. Conecta WS01, revisa los logs del RADIUS y del AP, y envíalos a Wazuh.

> 🧪 **Práctica 15.2 — VPN con WireGuard y detección.** Monta WireGuard en OPNsense o en SRV-LNX01, conecta un cliente y:
> - Verifica con `wg show` el último *handshake* y los bytes transferidos.
> - Envía los logs de conexión al SIEM.
> - Escribe una alerta para conexiones VPN fuera del horario de 7:00 a 21:00.

## Resumen

- Wi-Fi: usa **WPA3** (o WPA2-AES como mínimo), **PMF**, sin WPS. En empresa, **WPA2/3-Enterprise con EAP-TLS** y validación estricta del servidor RADIUS.
- Ataques: captura de handshake, desautenticación, **Evil Twin**, AP no autorizados; defensas: WPA3/SAE, PMF, 802.1X, **WIPS**.
- VPN: **IPsec/IKEv2**, **SSL VPN**, **WireGuard**; los concentradores VPN son objetivo prioritario → **MFA, parcheo urgente, mínimo acceso, monitorización**.
- Acceso remoto: RDP/SSH nunca expuestos, **bastiones con grabación**, una sola herramienta RMM autorizada, proveedores vía PAM.

## Autoevaluación

1. ¿Por qué WPA2-PSK es vulnerable aunque el cifrado AES sea fuerte?
2. ¿Qué aporta SAE en WPA3?
3. ¿Qué configuración en el cliente evita que un Evil Twin robe credenciales con PEAP?
4. ¿Qué ventaja tiene EAP-TLS sobre PEAP-MSCHAPv2?
5. Nombra cinco medidas para proteger un concentrador VPN.
6. ¿Por qué hay que controlar las herramientas de acceso remoto como AnyDesk?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque la contraseña compartida puede crackearse offline tras capturar el handshake o el PMKID; la fortaleza depende de la contraseña.
2. Un intercambio de claves (Dragonfly) resistente a ataques de diccionario offline y con *forward secrecy*.
3. Validar el certificado del servidor RADIUS (CA de confianza y nombre del servidor concretos) sin permitir que el usuario acepte certificados desconocidos.
4. No hay contraseñas que robar ni crackear: la autenticación usa certificados, y además identifica dispositivos gestionados.
5. MFA, parcheo urgente, certificados de máquina, acceso mínimo segmentado, interfaz de gestión no expuesta, logs al SIEM con alertas, comprobaciones de integridad tras avisos.
6. Porque los atacantes las usan para persistencia y control remoto (T1219) y en estafas; si no están autorizadas, su presencia es un indicador de compromiso.
</details>

## Referencias

- Wi-Fi Alliance, *WPA3 Specification* y *Wi-Fi CERTIFIED Enhanced Open*.
- NIST SP 800-153 (WLAN), SP 800-77r1 (IPsec VPN), SP 800-46r2 (teletrabajo y acceso remoto).
- CISA/NSA, *Selecting and Hardening Remote Access VPN Solutions*.
- CISA, *Guide to Securing Remote Access Software*.
- WireGuard: <https://www.wireguard.com/papers/wireguard.pdf>
