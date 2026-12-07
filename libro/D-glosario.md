# Apéndice D. Glosario

Términos ordenados alfabéticamente. Entre paréntesis, el capítulo donde se explican con más detalle.

| Término | Definición |
|---|---|
| **2FA / MFA** | Autenticación con dos o más factores de distinto tipo (sabes, tienes, eres) (33) |
| **ABAC** | Control de acceso basado en atributos (33) |
| **ACL** | Lista de control de acceso: quién puede hacer qué sobre un recurso (7, 11, 13) |
| **Acceso condicional** | Políticas de Entra ID que deciden el acceso según usuario, dispositivo, ubicación y riesgo (20) |
| **AD / AD DS** | Active Directory Domain Services: servicio de directorio de Microsoft (11) |
| **AiTM** | *Adversary-in-the-Middle*: phishing con proxy inverso que roba la cookie de sesión tras el MFA (17, 20) |
| **Air gap** | Aislamiento físico o lógico total de una red o copia (34) |
| **ALE / SLE / ARO** | Pérdida anual esperada = pérdida por evento × frecuencia anual (35) |
| **AMSI** | Interfaz de Windows que permite al antimalware inspeccionar scripts en memoria (10, 27) |
| **APT** | Amenaza persistente avanzada: atacante con recursos, objetivos y persistencia (5) |
| **ASR** | Reglas de reducción de la superficie de ataque de Microsoft Defender (10) |
| **ATT&CK** | Base de conocimiento de MITRE de tácticas y técnicas de atacantes (5, 26) |
| **Baliza (*beacon*)** | Conexión periódica de un malware a su C2 (14, 30) |
| **Bastionado (*hardening*)** | Reducir la superficie de ataque de un sistema con configuración segura (8, 10) |
| **BEC** | *Business Email Compromise*: fraude con correo corporativo comprometido o suplantado (17) |
| **BIA** | Análisis de impacto en el negocio (34) |
| **BloodHound** | Herramienta que modela rutas de ataque en AD mediante grafos (12) |
| **Blue Team** | Equipo defensivo (1) |
| **BYOVD** | *Bring Your Own Vulnerable Driver*: cargar un driver legítimo vulnerable para desactivar defensas (27) |
| **C2 / C&C** | Infraestructura de mando y control del atacante (5) |
| **CASB** | Intermediario de seguridad para el acceso a la nube (18) |
| **CIA (tríada)** | Confidencialidad, integridad y disponibilidad (1) |
| **CIEM / CNAPP / CSPM / CWPP** | Familias de herramientas de seguridad cloud: permisos, plataforma integral, postura, cargas (18) |
| **CISO** | Responsable de seguridad de la información (35) |
| **CSIRT / CERT** | Equipo de respuesta a incidentes (28) |
| **CTI** | Inteligencia de ciberamenazas (30) |
| **CVE / CVSS / CWE** | Identificador de vulnerabilidad / puntuación de severidad / tipo de debilidad (32) |
| **DCSync** | Técnica que simula un DC para obtener hashes mediante replicación (12) |
| **Defensa en profundidad** | Varias capas de controles independientes (1) |
| **DFIR** | Forense digital y respuesta a incidentes (29) |
| **DKIM / DMARC / SPF** | Mecanismos de autenticación del correo electrónico (17) |
| **DLP** | Prevención de fuga de datos (21) |
| **DMZ** | Zona desmilitarizada: red intermedia para servicios expuestos (13) |
| **DNSSEC** | Firma de las respuestas DNS (3, 16) |
| **EDR / XDR / MDR** | Detección y respuesta en endpoint / extendida / gestionada como servicio (27) |
| **ENS** | Esquema Nacional de Seguridad (35) |
| **EPSS** | Probabilidad estimada de explotación de una vulnerabilidad en 30 días (32) |
| **Exploit** | Código o técnica que aprovecha una vulnerabilidad (5) |
| **Falso positivo / negativo** | Alerta sin ataque real / ataque sin alerta (26) |
| **FIDO2 / Passkey** | Autenticación sin contraseña con criptografía de clave pública ligada al dominio (33) |
| **GPO** | Objeto de directiva de grupo (11) |
| **gMSA** | Cuenta de servicio administrada de grupo, con contraseña rotada automáticamente (12) |
| **Golden / Silver ticket** | Tickets Kerberos falsificados con el hash de krbtgt / de una cuenta de servicio (12) |
| **Hash** | Resumen criptográfico de longitud fija de unos datos (4) |
| **HIDS / NIDS** | Detección de intrusiones en host / en red (8, 14) |
| **Honeypot / honeytoken** | Señuelo para detectar atacantes (26) |
| **IaC** | Infraestructura como código (22) |
| **IAM** | Gestión de identidades y accesos (19, 33) |
| **IdP / SP** | Proveedor de identidad / proveedor de servicio (33) |
| **IGA** | Gobierno y administración de identidades (33) |
| **Inmutabilidad** | Propiedad de una copia que no puede modificarse ni borrarse hasta una fecha (34) |
| **IOC / IOA** | Indicador de compromiso / de ataque (30) |
| **ITDR** | Detección y respuesta de amenazas de identidad (33) |
| **JIT / JEA** | Privilegios justo a tiempo / la administración justa necesaria (33) |
| **JWT** | Token JSON firmado (33) |
| **KEV** | Catálogo de CISA de vulnerabilidades explotadas activamente (32) |
| **Kerberoasting** | Solicitar tickets de servicio para crackear offline la contraseña de cuentas con SPN (12) |
| **Kill chain** | Modelo de fases de un ataque (Lockheed Martin) (5) |
| **KQL / SPL** | Lenguajes de consulta de Microsoft (Kusto) y Splunk (25) |
| **LAPS** | Solución de Microsoft para contraseñas de administrador local únicas y rotadas (10) |
| **LLM** | Modelo grande de lenguaje (23) |
| **LOLBin / LOLBAS** | Binarios legítimos del sistema usados por atacantes (*Living off the Land*) (27) |
| **LSASS** | Proceso de Windows que gestiona la autenticación y guarda credenciales en memoria (9, 12) |
| **Mínimo privilegio** | Conceder solo los permisos imprescindibles (1) |
| **MTTD / MTTR** | Tiempo medio de detección / de respuesta (28) |
| **NAC** | Control de acceso a la red (13, 15) |
| **NHI** | Identidades no humanas: cuentas de servicio, claves, agentes (33) |
| **NIS2 / DORA** | Normativa europea de ciberseguridad / resiliencia digital financiera (35) |
| **NTLM** | Protocolo de autenticación heredado de Windows (11) |
| **OAuth 2.0 / OIDC / SAML** | Protocolos de autorización delegada / autenticación / federación (33) |
| **OSINT** | Inteligencia de fuentes abiertas (30) |
| **OT / ICS / SCADA** | Tecnología operacional / sistemas de control industrial (16) |
| **PAM** | Gestión de accesos privilegiados (33); en Linux, también *Pluggable Authentication Modules* (8) |
| **Pass-the-hash / ticket** | Autenticarse con un hash NTLM o un ticket Kerberos robados (12) |
| **PAW** | Estación de trabajo de acceso privilegiado (12) |
| **Phishing / spear phishing / vishing / smishing / quishing** | Engaños por correo / dirigidos / por voz / SMS / código QR (17) |
| **PKI** | Infraestructura de clave pública (4) |
| **Playbook / runbook** | Procedimiento de respuesta paso a paso (28) |
| **Prompt injection** | Instrucciones maliciosas que manipulan un LLM (23) |
| **Purple Team** | Colaboración ofensiva-defensiva para mejorar detecciones (26) |
| **RAG** | Generación aumentada con recuperación de documentos (23) |
| **Ransomware** | Malware que cifra datos y/o los roba para extorsionar (34) |
| **RBAC** | Control de acceso basado en roles (33) |
| **Red Team** | Equipo que emula atacantes (1) |
| **RPO / RTO / MTD** | Pérdida de datos tolerable / tiempo de recuperación / interrupción máxima tolerable (34) |
| **Sandbox** | Entorno aislado para ejecutar código sospechoso (31) |
| **SASE / SSE / ZTNA** | Servicios de red y seguridad en la nube / acceso de confianza cero a aplicaciones (15, 33) |
| **SBOM** | Lista de componentes de un software (22) |
| **SGSI** | Sistema de gestión de seguridad de la información (35) |
| **SIEM / SOAR** | Gestión de eventos de seguridad / orquestación y respuesta automatizada (25, 28) |
| **Sigma / YARA / Suricata** | Formatos de reglas de detección para logs / ficheros / red (26, 31, 14) |
| **SOC** | Centro de operaciones de seguridad (28) |
| **SPN** | Nombre principal de servicio en Kerberos (11) |
| **Sysmon** | Herramienta de Microsoft que genera telemetría detallada de Windows (9) |
| **Threat hunting** | Búsqueda proactiva de amenazas no detectadas (30) |
| **Tiering** | Separación de cuentas y sistemas administrativos por niveles de criticidad (12) |
| **TLP** | Protocolo de semáforo para compartir información (30) |
| **TTP** | Tácticas, técnicas y procedimientos (5) |
| **UEBA** | Analítica de comportamiento de usuarios y entidades (25) |
| **VLAN** | Red de área local virtual (13) |
| **VPN** | Red privada virtual (15) |
| **WAF** | Cortafuegos de aplicaciones web (17) |
| **Zero-day** | Vulnerabilidad explotada antes de que exista parche (32) |
| **Zero Trust** | Modelo de seguridad que no confía por ubicación y verifica cada acceso (33) |
