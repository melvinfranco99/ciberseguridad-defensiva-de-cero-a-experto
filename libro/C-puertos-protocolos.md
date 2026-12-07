# Apéndice C. Puertos y protocolos

## C.1 Puertos más habituales

| Puerto | Proto | Servicio | Notas de seguridad |
|---|---|---|---|
| 20/21 | TCP | FTP | Texto claro; sustituir por SFTP/FTPS |
| **22** | TCP | SSH / SFTP | Solo con claves, sin root, restringido por origen |
| 23 | TCP | Telnet | Texto claro; prohibido. Aún aparece en IoT/OT |
| **25** | TCP | SMTP | Entre servidores; salida restringida a la pasarela de correo |
| 465 / 587 | TCP | SMTPS / envío autenticado | |
| **53** | TCP/UDP | DNS | Túneles DNS; solo resolutores internos hacia fuera |
| 67/68 | UDP | DHCP | DHCP falso (*rogue*): *DHCP snooping* |
| 69 | UDP | TFTP | Sin autenticación; configuración de equipos de red |
| **80** | TCP | HTTP | Redirigir a HTTPS |
| **88** | TCP/UDP | Kerberos | Controladores de dominio |
| 110 / 995 | TCP | POP3 / POP3S | |
| 123 | UDP | NTP | La hora correcta es vital para los logs (y Kerberos) |
| **135** | TCP | RPC Endpoint Mapper | DCOM, WMI; nunca hacia Internet |
| 137–139 | UDP/TCP | NetBIOS | Heredado; desactivar NBT-NS/LLMNR (envenenamiento) |
| 143 / 993 | TCP | IMAP / IMAPS | |
| 161/162 | UDP | SNMP | v1/v2c con comunidad «public» = fuga de información; usar v3 |
| **389** / **636** | TCP/UDP | LDAP / LDAPS | Firma y *channel binding* obligatorios |
| **443** | TCP/UDP | HTTPS (UDP = QUIC/HTTP/3) | La mayoría del C2 moderno también va por aquí |
| **445** | TCP | SMB | Nunca expuesto a Internet; bloquear entre estaciones; SMBv1 desactivado |
| 500 / 4500 | UDP | IKE / IPsec NAT-T | VPN |
| 514 | UDP/TCP | Syslog | Preferir TCP/TLS (6514) |
| 1433 | TCP | Microsoft SQL Server | |
| 1521 | TCP | Oracle | |
| 1723 | TCP | PPTP | Inseguro; obsoleto |
| 1812/1813 | UDP | RADIUS | 802.1X, VPN; *Blast-RADIUS*: usar RADIUS sobre TLS o `Message-Authenticator` |
| 2049 | TCP | NFS | |
| 2375 / 2376 | TCP | API de Docker (sin TLS / con TLS) | 2375 expuesto = control total del host |
| 3268 / 3269 | TCP | Catálogo global (LDAP / LDAPS) | |
| **3306** | TCP | MySQL / MariaDB | |
| **3389** | TCP/UDP | RDP | Nunca expuesto; detrás de VPN/ZTNA/RD Gateway con MFA |
| 5060 / 5061 | UDP/TCP | SIP / SIP-TLS | VoIP, fraude telefónico (cap. 16) |
| 5432 | TCP | PostgreSQL | |
| 5900 | TCP | VNC | A menudo sin contraseña robusta |
| **5985 / 5986** | TCP | WinRM (HTTP / HTTPS) | Movimiento lateral; restringir a PAW |
| 6379 | TCP | Redis | Sin autenticación por defecto en versiones antiguas |
| 6443 | TCP | API de Kubernetes | |
| 8080 / 8443 | TCP | HTTP(S) alternativos, paneles de gestión | Consolas expuestas por error |
| 9200 | TCP | Elasticsearch | Fugas masivas por instancias abiertas |
| 10250 | TCP | Kubelet | Ejecución en pods si está expuesto sin autenticación |
| 27017 | TCP | MongoDB | |
| **502** | TCP | Modbus/TCP | OT, sin autenticación (cap. 16) |
| 102 | TCP | Siemens S7 (ISO-TSAP) | OT |
| 20000 | TCP | DNP3 | OT (energía, agua) |
| 44818 / 2222 | TCP/UDP | EtherNet/IP (CIP) | OT |
| 4840 | TCP | OPC UA | OT; admite seguridad si se configura |
| 1883 / 8883 | TCP | MQTT / MQTT-TLS | IoT |
| 2152 | UDP | GTP-U | Redes móviles (cap. 16) |
| 2123 | UDP | GTP-C | Redes móviles |
| 179 | TCP | BGP | (cap. 16) |
| 3478 | UDP/TCP | STUN/TURN | WebRTC, Teams |
| 51820 | UDP | WireGuard (habitual) | |
| 1194 | UDP | OpenVPN (habitual) | |

> 🔍 **Puertos que no deberían verse en la salida a Internet de una estación de trabajo:** 25 (salvo el servidor de correo), 445, 135–139, 389, 3389, 5985/5986, 22 (salvo excepciones), 4444 (Metasploit por defecto), 1080 (SOCKS), 6667 (IRC), 9001/9030 (Tor) y cualquier puerto alto con tráfico periódico regular (*beaconing*).

## C.2 Modelos OSI y TCP/IP con ejemplos

| OSI | TCP/IP | Ejemplos | Controles / ataques |
|---|---|---|---|
| 7 Aplicación | Aplicación | HTTP, DNS, SMTP, LDAP, SMB | WAF, filtrado de correo, inyecciones |
| 6 Presentación | | TLS, codificaciones | Certificados, cifrados |
| 5 Sesión | | RPC, sesiones NetBIOS | Secuestro de sesión |
| 4 Transporte | Transporte | TCP, UDP, QUIC | Cortafuegos con estado, SYN flood |
| 3 Red | Internet | IP, ICMP, IPsec, BGP | ACL, *spoofing*, *hijacking* de rutas |
| 2 Enlace | Acceso a red | Ethernet, 802.11, ARP, VLAN | Port security, DAI, 802.1X, *ARP spoofing* |
| 1 Física | | Cables, radio | Acceso físico, *jamming* |

## C.3 Indicadores TCP

| Indicador | Significado | Patrón sospechoso |
|---|---|---|
| SYN | Inicio de conexión | Muchos SYN sin respuesta: escaneo o SYN flood |
| SYN-ACK | Aceptación | |
| ACK | Confirmación | |
| FIN | Fin ordenado | Escaneo FIN (`nmap -sF`) |
| RST | Reinicio | Muchos RST: puertos cerrados escaneados |
| PSH | Entregar ya los datos | |
| URG | Urgente | Combinaciones FIN+PSH+URG: escaneo *Xmas* |

## C.4 Rangos de direcciones especiales

| Rango | Uso |
|---|---|
| 10.0.0.0/8 · 172.16.0.0/12 · 192.168.0.0/16 | Privadas (RFC 1918) |
| 100.64.0.0/10 | CGNAT (RFC 6598) |
| 127.0.0.0/8 · ::1 | Bucle local |
| 169.254.0.0/16 · fe80::/10 | Enlace local (APIPA); **169.254.169.254** = servicio de metadatos de la nube (SSRF) |
| 192.0.2.0/24 · 198.51.100.0/24 · 203.0.113.0/24 | **Documentación** (RFC 5737): los usados en los ejemplos de este libro |
| 224.0.0.0/4 · ff00::/8 | Multidifusión |
| fc00::/7 | IPv6 privadas (ULA) |
| 2001:db8::/32 | IPv6 de documentación |
