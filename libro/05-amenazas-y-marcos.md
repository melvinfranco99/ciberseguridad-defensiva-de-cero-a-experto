# Capítulo 5. Amenazas, atacantes y marcos de referencia

**Nivel:** 🟢 Principiante → 🟡 Intermedio · **Tiempo estimado:** 6 horas · **Certificaciones relacionadas:** Security+ (dominio 2), CySA+, BTL1, CISSP (dominio 1), GCIH

## Lo que aprenderás

- Los **tipos de amenazas** actuales: ransomware, phishing, BEC, cadena de suministro, APT, insiders, DDoS…
- La **taxonomía del malware**: virus, gusanos, troyanos, RAT, *stealers*, *loaders*, rootkits…
- **Ingeniería social**: por qué funciona y cómo se combate.
- Los modelos que describen **cómo ataca un adversario**: *Cyber Kill Chain*, **MITRE ATT&CK**, *Unified Kill Chain*, Modelo Diamante.
- Los marcos que organizan **la defensa**: **NIST CSF 2.0**, **CIS Controls v8.1**, **ISO/IEC 27001:2022**, **MITRE D3FEND**, y la normativa europea y española (**NIS2, DORA, ENS, RGPD**).
- Casos reales que cambiaron el sector y las lecciones que dejaron.

---

## 5.1 El panorama de amenazas

Cada año, organismos como **ENISA** (*Threat Landscape*), **INCIBE**, **CCN-CERT** (*Ciberamenazas y Tendencias*), **Verizon** (*Data Breach Investigations Report*, DBIR), **Mandiant** (*M-Trends*), **CrowdStrike** (*Global Threat Report*) o **Microsoft** (*Digital Defense Report*) publican informes. Aunque cambian las cifras, las conclusiones se repiten:

| Tendencia | Qué significa para el defensor |
|---|---|
| El **robo y abuso de credenciales** y la **explotación de vulnerabilidades** en sistemas expuestos (VPN, firewalls, gestores de ficheros) son las principales vías de entrada | MFA resistente al phishing, gestión de parches de lo expuesto a Internet, inventario de superficie externa |
| El **ransomware** sigue siendo la amenaza con más impacto, cada vez más con **doble extorsión** (cifran + roban y amenazan con publicar) | Backups inmutables, detección temprana del movimiento lateral, prevención de exfiltración |
| El **factor humano** (phishing, errores, uso indebido) aparece en la mayoría de las brechas | Concienciación continua, controles técnicos que no dependan solo del usuario |
| Los atacantes **«viven del terreno»** (*living off the land*): usan herramientas legítimas (PowerShell, RDP, herramientas de acceso remoto comerciales) | Detección por comportamiento, no solo por firmas |
| La **identidad** es el nuevo perímetro: ataques a Entra ID/Okta, robo de *tokens* de sesión, fatiga de MFA | Protección de identidades, acceso condicional, ITDR (cap. 33) |
| La **cadena de suministro** (proveedores, software, librerías open source) es un vector creciente | Gestión de terceros, SBOM, control de dependencias |
| La **IA generativa** abarata el phishing creíble, los *deepfakes* de voz y vídeo y acelera a los atacantes | Procedimientos de verificación fuera de banda, formación actualizada (cap. 23–24) |
| El tiempo desde la publicación de una vulnerabilidad hasta su explotación masiva se ha reducido a **días** | Priorización por explotación real (CISA KEV, EPSS), cap. 32 |

### Las amenazas principales, una por una

#### Ransomware

Malware que **cifra** los ficheros y pide un rescate. Hoy funciona como una industria: **RaaS** (*Ransomware-as-a-Service*), donde unos desarrollan el ransomware, otros (**afiliados**) atacan, y otros (**IABs**, *Initial Access Brokers*) venden accesos a empresas ya comprometidas.

```mermaid
flowchart LR
    IAB[🕵️ Broker de acceso<br/>vende VPN/RDP comprometidos] --> AF[👤 Afiliado]
    DEV[👨‍💻 Operador RaaS<br/>desarrolla el ransomware,<br/>web de filtraciones, negociación] --> AF
    AF --> V[🏢 Víctima]
    V -->|rescate| AF
    AF -->|20–30 %| DEV
```

Fases típicas de un ataque de ransomware moderno (verás que encajan con la *kill chain*):

1. **Acceso inicial:** credenciales robadas de VPN/RDP, phishing, explotación de un dispositivo perimetral.
2. **Reconocimiento interno** con herramientas como AdFind, BloodHound, escáneres de red.
3. **Robo de credenciales** (volcado de LSASS, Kerberoasting) y **escalada** a administrador de dominio.
4. **Movimiento lateral** (RDP, PsExec, WMI) y despliegue de herramientas de acceso remoto (AnyDesk, ScreenConnect…).
5. **Desactivación de defensas** (EDR, antivirus, a veces con drivers vulnerables) y **borrado de copias** (instantáneas de volumen, consolas de backup).
6. **Exfiltración** de datos (rclone, MEGA, FTP).
7. **Cifrado** masivo, a menudo un viernes por la noche o en vacaciones.

> 📌 **Clave.** Entre el acceso inicial y el cifrado suelen pasar **días** (a veces horas). Es la **ventana del defensor**: todo lo que ocurre antes del cifrado es detectable si tienes visibilidad.

#### Phishing y sus variantes

| Variante | Descripción |
|---|---|
| **Phishing** | Correo masivo que suplanta a una entidad para robar credenciales o instalar malware |
| **Spear phishing** | Dirigido a una persona concreta, muy personalizado |
| **Whaling** | Dirigido a directivos |
| **Smishing** | Por SMS («su paquete está retenido») |
| **Vishing** | Por voz (falso técnico de soporte, falso banco), cada vez más con **voz clonada por IA** |
| **Quishing** | Con **códigos QR** (el enlace no lo ve el filtro de correo) |
| **AiTM phishing** (*Adversary-in-the-Middle*) | Páginas proxy (Evilginx, kits como Tycoon 2FA) que roban la **cookie de sesión** y **saltan el MFA** tradicional |
| **Consent phishing** | Engaña al usuario para que autorice una aplicación OAuth maliciosa con acceso a su correo |
| **Callback phishing** | El correo no tiene enlaces ni adjuntos: pide llamar a un teléfono, donde convencen a la víctima de instalar software remoto |

#### BEC (*Business Email Compromise*) o fraude del CEO

El atacante compromete o suplanta el correo de un directivo o proveedor y pide una **transferencia urgente** o un **cambio de cuenta bancaria**. No hay malware: solo engaño. Es de los fraudes con **más pérdidas económicas** según el FBI (IC3).

> 🛡️ **Defensa.** Procedimiento obligatorio de **verificación por otro canal** (llamar al número conocido, no al del correo) para cualquier cambio de datos bancarios; DMARC; alertas por reglas de reenvío de buzón; formación específica para finanzas.

#### Ataques a la cadena de suministro

En lugar de atacarte a ti, atacan a **alguien en quien confías**: tu proveedor de software, tu MSP (proveedor de servicios gestionados), una librería open source.

| Caso | Año | Qué pasó |
|---|---|---|
| **SolarWinds (SUNBURST)** | 2020 | Actualización troyanizada del software Orion llegó a ~18.000 clientes, incluidas agencias de EE. UU. |
| **Kaseya VSA** | 2021 | Ransomware REvil distribuido a través de la herramienta de gestión de MSP a ~1.500 empresas |
| **3CX** | 2023 | Aplicación de telefonía firmada y troyanizada (a su vez, por otro ataque de cadena de suministro) |
| **MOVEit Transfer** | 2023 | Vulnerabilidad 0-day explotada masivamente por Cl0p para robar datos de miles de organizaciones |
| **xz utils** | 2024 | Puerta trasera insertada durante años en una librería de compresión de Linux por un «colaborador» paciente; descubierta casualmente por un ingeniero que notó 500 ms de retraso en SSH |

#### Amenazas internas (*insiders*)

Pueden ser **maliciosas** (robo de datos antes de irse a la competencia, sabotaje) o **accidentales** (enviar un Excel con datos de clientes a quien no debe, dejar un *bucket* público). Defensa: mínimo privilegio, DLP, monitorización de comportamiento (UEBA), procesos de baja inmediata de accesos.

#### DDoS

**Denegación de servicio distribuida**: saturar un servicio con tráfico desde miles de equipos (botnets de IoT como Mirai). Tipos: **volumétricos** (amplificación DNS/NTP/memcached), de **protocolo** (SYN flood) y de **aplicación** (capa 7, peticiones HTTP costosas). Defensa: proveedores anti-DDoS (Cloudflare, Akamai, AWS Shield, Azure DDoS Protection), CDN, limitación de tasa.

#### APT (amenazas persistentes avanzadas)

Grupos con recursos (a menudo vinculados a estados) que buscan **espionaje** o **sabotaje** a largo plazo. Se nombran de distintas maneras según el fabricante: **APT28** (Fancy Bear / Forest Blizzard), **APT29** (Cozy Bear / Midnight Blizzard), **Lazarus** (Corea del Norte), **Volt Typhoon** y **Salt Typhoon** (China, este último infiltrado en operadores de telecomunicaciones, cap. 16), **Sandworm** (sabotaje en Ucrania)… MITRE ATT&CK mantiene fichas de cada grupo con sus técnicas.

---

## 5.2 Taxonomía del malware

| Tipo | Qué hace | Cómo se propaga | Ejemplo |
|---|---|---|---|
| **Virus** | Infecta otros ficheros/programas | Necesita que el usuario ejecute el fichero infectado | Clásicos de los 90 |
| **Gusano** (*worm*) | Se propaga **solo** por la red explotando vulnerabilidades | Automático | WannaCry (2017), Conficker |
| **Troyano** | Se disfraza de programa legítimo | Engaño al usuario | Falsos instaladores, cracks |
| **RAT** (*Remote Access Trojan*) | Control remoto total del equipo | Troyano | AsyncRAT, Remcos |
| **Backdoor** | Puerta trasera para volver a entrar | Tras un compromiso | Webshells, xz utils |
| **Infostealer** | Roba contraseñas guardadas, cookies, carteras cripto | Cracks, anuncios maliciosos, phishing | RedLine, Lumma, Vidar |
| **Loader / Downloader / Dropper** | Primera fase: descarga e instala otro malware | Adjuntos, enlaces | Emotet, QakBot, SocGholish |
| **Ransomware** | Cifra y extorsiona | Fase final de una intrusión | LockBit, BlackCat/ALPHV, Akira, Play |
| **Wiper** | **Borra** o destruye datos (a menudo disfrazado de ransomware) | Sabotaje | NotPetya (2017), HermeticWiper (2022) |
| **Rootkit / Bootkit** | Se oculta en el kernel o el arranque | Tras obtener privilegios | BlackLotus |
| **Botnet** | Red de equipos zombis controlados | Gusanos, IoT con contraseñas por defecto | Mirai |
| **Cryptominer** | Usa tus recursos para minar criptomonedas | Servidores expuestos, contenedores | XMRig malicioso |
| **Spyware / Stalkerware** | Espía al usuario | Apps, exploits | Pegasus (nivel estatal) |
| **Adware / PUP** | Publicidad invasiva, software no deseado | Instaladores de «gratis» | |
| **Fileless** | Vive en memoria o usa herramientas del sistema | Scripts, macros | PowerShell en memoria |

> 💡 **Analogía.** Un *loader* es el **cerrajero** que abre la puerta y se va; luego entra el **ladrón** (el *infostealer* o la RAT), y semanas después puede llegar el **pirómano** (el ransomware). Si detectas al cerrajero, te ahorras todo lo demás.

---

## 5.3 Ingeniería social: hackear personas

La **ingeniería social** manipula a las personas para que hagan algo que no deberían. Funciona porque explota **sesgos humanos universales**. Robert Cialdini describió los principios de la persuasión que los atacantes usan:

| Principio | Cómo lo usa el atacante | Ejemplo |
|---|---|---|
| **Autoridad** | Se hace pasar por un jefe, policía, Hacienda, soporte técnico | «Soy el director financiero, necesito esta transferencia hoy» |
| **Urgencia / escasez** | No te deja tiempo para pensar | «Su cuenta se bloqueará en 2 horas» |
| **Miedo** | Amenaza con consecuencias | «Hemos detectado actividad ilegal en su equipo» |
| **Reciprocidad** | Te hace un favor para pedirte algo | «Te he solucionado la incidencia, ¿me confirmas tu código?» |
| **Prueba social** | «Todos lo han hecho ya» | «Ya han actualizado sus datos el 90 % de los empleados» |
| **Simpatía / confianza** | Se gana tu confianza | Perfiles falsos en LinkedIn, conversaciones largas |
| **Curiosidad / codicia** | Te tienta | «Nóminas 2027 de toda la plantilla.xlsx», USB tirado en el parking |

Técnicas físicas: ***tailgating*** (colarse detrás de alguien con tarjeta), ***pretexting*** (montar una historia creíble), ***dumpster diving*** (buscar en la basura), ***shoulder surfing*** (mirar por encima del hombro).

> 🛡️ **Defensa contra la ingeniería social.**
> - **Formación continua** con simulaciones realistas, sin culpabilizar: el objetivo es que la gente **reporte**, no que nunca falle.
> - Un **botón de «reportar phishing»** sencillo y respuesta rápida del SOC.
> - **Procedimientos** que no dependan de la buena fe: verificación fuera de banda, doble aprobación de pagos.
> - **Controles técnicos** que limiten el daño si alguien cae: MFA resistente a phishing (FIDO2/passkeys), mínimo privilegio, EDR.

---

## 5.4 Cómo ataca un adversario: la Cyber Kill Chain

En 2011, Lockheed Martin publicó la **Cyber Kill Chain**, un modelo de 7 fases inspirado en el ámbito militar. Su idea clave: **si rompes cualquier eslabón, detienes el ataque**.

![La Cyber Kill Chain con controles defensivos](img/kill-chain.svg)

| # | Fase | Qué hace el atacante | Qué puede hacer el defensor |
|---|---|---|---|
| 1 | **Reconocimiento** | Recopila información: empleados en LinkedIn, subdominios, tecnologías, correos | Reducir la exposición pública, vigilar escaneos, inteligencia de amenazas |
| 2 | **Armamento** (*weaponization*) | Prepara el arma: documento con macro, exploit, payload | (Fuera de tu alcance) CTI sobre herramientas en uso |
| 3 | **Entrega** (*delivery*) | Envía el arma: correo, web, USB | Filtrado de correo y web, bloqueo de adjuntos peligrosos |
| 4 | **Explotación** | Se ejecuta el código aprovechando un fallo o al usuario | Parches, bloqueo de macros, ASR, EDR |
| 5 | **Instalación** | Instala malware y persistencia | Control de aplicaciones, EDR, monitorizar autoarranques |
| 6 | **Mando y control (C2)** | El malware contacta con su servidor | Filtrado DNS/proxy, IDS, detección de *beaconing* |
| 7 | **Acciones sobre objetivos** | Roba datos, cifra, sabotea | DLP, segmentación, backups, detección de exfiltración |

> ⚠️ **Limitaciones.** La Kill Chain está muy centrada en el **perímetro** y en el malware. No describe bien lo que pasa **dentro** de la red (movimiento lateral, escalada) ni ataques sin malware (abuso de credenciales en la nube). Para eso existe ATT&CK.

---

## 5.5 MITRE ATT&CK: el «idioma común» de la seguridad

**MITRE ATT&CK®** (*Adversarial Tactics, Techniques, and Common Knowledge*) es una base de conocimiento **gratuita** de las tácticas y técnicas que usan los atacantes reales, basada en incidentes observados. Es, con diferencia, **el marco más usado por los equipos azules** en el día a día.

### Estructura

- **Tácticas** = el **porqué**: el objetivo del atacante en ese momento (las columnas).
- **Técnicas** y **subtécnicas** = el **cómo** (las celdas). Cada una tiene un identificador: `T1059.001` = *Command and Scripting Interpreter: PowerShell*.
- **Procedimientos** = el uso concreto por un grupo o malware.
- Además: **grupos** (G0016 = APT29), **software** (S0154 = Cobalt Strike), **mitigaciones** (M1032 = MFA), **fuentes de datos** y **detecciones**.

Existen matrices para **Enterprise** (Windows, Linux, macOS, nube, red, contenedores), **Mobile** e **ICS** (sistemas industriales).

### Las 14 tácticas de ATT&CK Enterprise

| ID | Táctica | El atacante quiere… | Ejemplo de técnica |
|---|---|---|---|
| TA0043 | **Reconnaissance** (Reconocimiento) | Recopilar información para planificar | T1593 Buscar en webs/redes sociales |
| TA0042 | **Resource Development** (Desarrollo de recursos) | Preparar infraestructura y herramientas | T1583 Adquirir infraestructura (dominios, VPS) |
| TA0001 | **Initial Access** (Acceso inicial) | Entrar | T1566 Phishing · T1190 Explotar aplicación expuesta · T1078 Cuentas válidas |
| TA0002 | **Execution** (Ejecución) | Ejecutar código | T1059.001 PowerShell · T1204 Ejecución por el usuario |
| TA0003 | **Persistence** (Persistencia) | Mantenerse tras reinicios | T1547.001 Claves Run · T1053.005 Tareas programadas · T1098 Manipular cuentas |
| TA0004 | **Privilege Escalation** (Escalada) | Obtener más permisos | T1068 Explotar vulnerabilidad local · T1548.002 Saltar UAC |
| TA0005 | **Defense Evasion** (Evasión de defensas) | No ser detectado | T1562.001 Desactivar herramientas de seguridad · T1070.001 Borrar logs de eventos |
| TA0006 | **Credential Access** (Acceso a credenciales) | Robar credenciales | T1003.001 Volcado de LSASS · T1558.003 Kerberoasting · T1110 Fuerza bruta |
| TA0007 | **Discovery** (Descubrimiento) | Entender el entorno | T1087 Enumerar cuentas · T1482 Confianzas de dominio · T1046 Escaneo de red |
| TA0008 | **Lateral Movement** (Movimiento lateral) | Saltar a otros equipos | T1021.001 RDP · T1021.002 SMB/Admin shares · T1550.002 Pass-the-Hash |
| TA0009 | **Collection** (Recolección) | Reunir los datos de interés | T1560 Comprimir datos · T1114 Recolectar correo |
| TA0011 | **Command and Control** | Comunicarse con lo comprometido | T1071.001 C2 por HTTP(S) · T1219 Software de acceso remoto |
| TA0010 | **Exfiltration** (Exfiltración) | Sacar los datos | T1567.002 Exfiltración a almacenamiento en la nube |
| TA0040 | **Impact** (Impacto) | Destruir, cifrar, manipular | T1486 Datos cifrados (ransomware) · T1490 Inhibir recuperación (borrar copias) |

> 💡 **Analogía.** ATT&CK es como el **catálogo de jugadas** de un deporte: «contraataque por banda», «presión alta»… Si los entrenadores (defensores) de todo el mundo usan los mismos nombres, pueden compartir análisis, comparar equipos y entrenar contra jugadas concretas.

### Cómo usa ATT&CK un equipo azul

1. **Mapear las detecciones:** etiquetar cada regla del SIEM/EDR con la técnica que detecta (cap. 26).
2. **Medir la cobertura:** colorear la matriz con lo que detectas → ver **huecos**. La herramienta oficial es **ATT&CK Navigator**.
3. **Priorizar:** cruzar con las técnicas que usan los grupos que atacan a tu sector.
4. **Comunicar incidentes:** «el atacante usó T1566.001 → T1059.001 → T1003.001 → T1021.002 → T1486».
5. **Planificar ejercicios Purple Team** con herramientas como **Atomic Red Team** (pruebas atómicas por técnica) o **MITRE Caldera**.
6. **Evaluar productos:** las **MITRE ATT&CK Evaluations** comparan EDR frente a emulaciones de grupos reales.

```mermaid
flowchart LR
    A[T1566.001<br/>Phishing con adjunto] --> B[T1204.002<br/>Usuario abre fichero]
    B --> C[T1059.001<br/>PowerShell]
    C --> D[T1105<br/>Descarga de herramientas]
    D --> E[T1003.001<br/>Volcado LSASS]
    E --> F[T1021.002<br/>SMB a otros equipos]
    F --> G[T1490<br/>Borrado de instantáneas]
    G --> H[T1486<br/>Cifrado ransomware]
```

> 🧪 **Práctica 5.1.** Entra en <https://attack.mitre.org>, busca la técnica **T1003.001 (LSASS Memory)** y lee: descripción, procedimientos de ejemplo, mitigaciones y **detección**. Después abre **ATT&CK Navigator** (<https://mitre-attack.github.io/attack-navigator/>), crea una capa y colorea en verde las técnicas que crees que tu organización (o tu laboratorio) puede detectar hoy.

### MITRE D3FEND: el reverso defensivo

**D3FEND** (<https://d3fend.mitre.org>) es la contraparte defensiva: un catálogo de **técnicas defensivas** (*Harden*, *Detect*, *Isolate*, *Deceive*, *Evict*, *Restore*…) enlazadas con las técnicas de ATT&CK que contrarrestan. Útil para justificar inversiones: «esta técnica de ataque se contrarresta con estas defensas».

### Otros modelos de ataque

- **Unified Kill Chain** (Paul Pols, 2017): 18 fases que unen Kill Chain y ATT&CK en tres grandes bloques: *In* (entrar), *Through* (moverse dentro), *Out* (lograr el objetivo).
- **Modelo Diamante** (*Diamond Model*): describe cada evento de intrusión con cuatro vértices — **Adversario**, **Capacidad** (malware/herramientas), **Infraestructura** (IPs, dominios) y **Víctima** — para pivotar en inteligencia de amenazas (cap. 30).

```mermaid
flowchart TB
    A((Adversario)) --- C((Capacidad))
    A --- I((Infraestructura))
    C --- V((Víctima))
    I --- V
    C --- I
```

---

## 5.6 Marcos para organizar la defensa

### NIST Cybersecurity Framework 2.0

Publicado en febrero de 2024. Es voluntario, aplicable a cualquier organización y sector. Estructura: **6 funciones** → **22 categorías** → **106 subcategorías** (resultados deseados).

![Las seis funciones del NIST CSF 2.0](img/nist-csf.svg)

| Función | Categorías (código) |
|---|---|
| **Govern (GV)** | Contexto organizativo (GV.OC), Estrategia de gestión de riesgos (GV.RM), Roles y responsabilidades (GV.RR), Política (GV.PO), Supervisión (GV.OV), Gestión de riesgos de la cadena de suministro (GV.SC) |
| **Identify (ID)** | Gestión de activos (ID.AM), Evaluación de riesgos (ID.RA), Mejora (ID.IM) |
| **Protect (PR)** | Gestión de identidades, autenticación y control de acceso (PR.AA), Concienciación y formación (PR.AT), Seguridad de los datos (PR.DS), Seguridad de plataformas (PR.PS), Resiliencia de la infraestructura tecnológica (PR.IR) |
| **Detect (DE)** | Monitorización continua (DE.CM), Análisis de eventos adversos (DE.AE) |
| **Respond (RS)** | Gestión de incidentes (RS.MA), Análisis (RS.AN), Comunicación (RS.CO), Mitigación (RS.MI) |
| **Recover (RC)** | Ejecución del plan de recuperación (RC.RP), Comunicación (RC.CO) |

Se usa con **perfiles**: el **perfil actual** (dónde estás) y el **perfil objetivo** (dónde quieres estar), y los **niveles** (*tiers*) de madurez del 1 (parcial) al 4 (adaptativo).

### CIS Critical Security Controls v8.1

El **Center for Internet Security** publica 18 controles **priorizados y muy prácticos**, divididos en tres **Grupos de Implementación** (IG1 = «higiene básica» para cualquier organización, 56 salvaguardas; IG2; IG3 para organizaciones maduras).

| # | Control CIS v8.1 | Capítulos |
|---|---|---|
| 1 | Inventario y control de activos empresariales | 32 |
| 2 | Inventario y control de activos de software | 10, 32 |
| 3 | Protección de datos | 4, 21 |
| 4 | Configuración segura de activos y software | 8, 10 |
| 5 | Gestión de cuentas | 11, 33 |
| 6 | Gestión del control de acceso | 33 |
| 7 | Gestión continua de vulnerabilidades | 32 |
| 8 | Gestión de registros de auditoría | 25 |
| 9 | Protección de correo y navegador | 17 |
| 10 | Defensas contra malware | 27 |
| 11 | Recuperación de datos | 34 |
| 12 | Gestión de la infraestructura de red | 13 |
| 13 | Monitorización y defensa de la red | 14 |
| 14 | Concienciación y formación en seguridad | 5, 17 |
| 15 | Gestión de proveedores de servicios | 35 |
| 16 | Seguridad del software de aplicación | 17, 22 |
| 17 | Gestión de la respuesta a incidentes | 28 |
| 18 | Pruebas de penetración | 37 |

> 📌 **Clave.** Si una pyme te pregunta «¿por dónde empiezo?», la respuesta corta es: **CIS IG1** (o, en España, las **medidas del ENS de categoría BÁSICA** o la guía de INCIBE para pymes). Los CIS Benchmarks, además, son guías de bastionado detalladas para cada sistema operativo y servicio (cap. 8 y 10).

### ISO/IEC 27001:2022 y 27002:2022

**ISO/IEC 27001** es la norma internacional **certificable** para un **Sistema de Gestión de Seguridad de la Información (SGSI)**: define cómo gestionar la seguridad como un proceso continuo (ciclo **PDCA**: Planificar, Hacer, Verificar, Actuar). Su **Anexo A** incluye **93 controles** en 4 temas: **Organizacionales** (37), **de Personas** (8), **Físicos** (14) y **Tecnológicos** (34). La **ISO/IEC 27002** explica cada control en detalle. Las organizaciones certificadas con la versión 2013 tuvieron que migrar a la de 2022 antes de octubre de 2025. Lo veremos en el capítulo 35.

### Normativa europea y española

| Norma | Ámbito | Puntos clave para el defensor |
|---|---|---|
| **RGPD** (Reglamento General de Protección de Datos) + **LOPDGDD** | Cualquier tratamiento de datos personales | Seguridad adecuada al riesgo (art. 32); **notificación de brechas a la AEPD en 72 h** (art. 33) |
| **NIS2** (Directiva UE 2022/2555) | Entidades **esenciales e importantes** de 18 sectores (energía, transporte, banca, salud, agua, infraestructura digital, administración, telecomunicaciones, proveedores de servicios gestionados, fabricación…) | Gestión de riesgos, medidas mínimas (art. 21), **responsabilidad de la dirección**, notificación: alerta temprana **24 h**, notificación **72 h**, informe final **1 mes**; multas de hasta 10 M€ o 2 % de la facturación |
| **DORA** (Reglamento UE 2022/2554) | Sector **financiero** (aplica desde enero de 2025) | Gestión de riesgos TIC, notificación de incidentes graves, **pruebas de resiliencia** (TLPT/TIBER-EU), riesgo de **proveedores TIC** |
| **ENS** (Esquema Nacional de Seguridad, Real Decreto 311/2022) | **Sector público español** y sus proveedores | Categorías BÁSICA/MEDIA/ALTA; medidas organizativas, operacionales y de protección; guías **CCN-STIC**; certificación de conformidad |
| **Cyber Resilience Act (CRA)** | Fabricantes de **productos con elementos digitales** vendidos en la UE | Seguridad por diseño, gestión de vulnerabilidades, notificación de vulnerabilidades explotadas (obligaciones escalonadas hasta 2027) |
| **AI Act** (Reglamento de IA) | Sistemas de IA | Obligaciones por nivel de riesgo, incluida la ciberseguridad de sistemas de alto riesgo (cap. 23) |

> 📌 **Clave — España y NIS2.** La transposición de NIS2 en España se ha tramitado mediante una nueva Ley de Coordinación y Gobernanza de la Ciberseguridad. Consulta siempre la versión vigente en el BOE y las guías de INCIBE y CCN: en normativa, **la fuente oficial manda**.

---

## 5.7 Casos reales y sus lecciones

| Caso | Año | Qué pasó | Lección para el defensor |
|---|---|---|---|
| **WannaCry** | 2017 | Gusano-ransomware que usó **EternalBlue** (SMBv1). Afectó a >200.000 equipos en 150 países (NHS británico, Telefónica…). El parche MS17-010 existía desde hacía 2 meses | **Parchear** lo crítico rápido; desactivar SMBv1; no exponer 445; segmentar |
| **NotPetya** | 2017 | *Wiper* disfrazado de ransomware distribuido mediante la actualización de un software contable ucraniano. Maersk tuvo que reinstalar ~45.000 PCs y 4.000 servidores; se salvó gracias a un controlador de dominio que estaba **desconectado por un apagón** en Ghana | Cadena de suministro; **backups offline** de AD; plan de recuperación del dominio |
| **Equifax** | 2017 | Robo de datos de ~147 millones de personas por una vulnerabilidad de Apache Struts **sin parchear** durante meses; un certificado caducado impidió ver el tráfico exfiltrado | Inventario de activos, gestión de vulnerabilidades, **monitorizar la monitorización** |
| **SolarWinds** | 2020 | Ver arriba. Los atacantes después pivotaron a Microsoft 365 y Azure AD falsificando tokens SAML (*Golden SAML*) | Supervisar identidades en la nube; proteger los servidores de federación como «Tier 0» |
| **Colonial Pipeline** | 2021 | Ransomware DarkSide entró por una **cuenta VPN antigua sin MFA**. Se paró el oleoducto que abastece la costa este de EE. UU. | **MFA en todo acceso remoto**; desactivar cuentas inactivas; separar IT de OT |
| **Log4Shell** (CVE-2021-44228) | 2021 | Vulnerabilidad crítica en una librería Java omnipresente | **Inventario de software (SBOM)**; capacidad de respuesta rápida ante vulnerabilidades masivas |
| **Uber** | 2022 | Atacante consiguió acceso por **fatiga de MFA** (bombardeo de notificaciones + mensaje por WhatsApp haciéndose pasar por soporte) y encontró credenciales de administrador en un script | MFA con *number matching* o FIDO2; gestión de secretos |
| **MGM Resorts** | 2023 | Scattered Spider llamó al **servicio de soporte** suplantando a un empleado para resetear su MFA | Procedimientos robustos de verificación de identidad en el *help desk* |
| **Change Healthcare** | 2024 | Ransomware tras acceso por un portal remoto **sin MFA**; afectó a gran parte del sistema sanitario de EE. UU.; rescate pagado de 22 M$ | MFA en todo; resiliencia de proveedores críticos |
| **Interrupción de CrowdStrike** | 2024 | No fue un ataque: una actualización de contenido defectuosa del EDR provocó pantallas azules en ~8,5 millones de equipos Windows | La **disponibilidad** también es seguridad; despliegues escalonados; planes de recuperación ante fallos de proveedores |
| **Salt Typhoon** | 2024 | Grupo estatal chino comprometió **varios operadores de telecomunicaciones** de EE. UU. y otros países, accediendo incluso a sistemas de interceptación legal | Las telecos son infraestructura crítica; bastionado de equipos de red, monitorización del plano de gestión (cap. 16) |

---

## 5.8 Modelado de amenazas

El **modelado de amenazas** responde a cuatro preguntas (Adam Shostack):

1. ¿En qué estamos trabajando? (diagrama del sistema)
2. ¿Qué puede salir mal? (amenazas)
3. ¿Qué vamos a hacer al respecto? (controles)
4. ¿Lo hemos hecho bien? (validación)

Para la pregunta 2, el método más conocido es **STRIDE** (Microsoft):

| Letra | Amenaza | Propiedad violada | Ejemplo | Control |
|---|---|---|---|---|
| **S** | *Spoofing* (suplantación) | Autenticidad | Login con credenciales robadas | MFA |
| **T** | *Tampering* (manipulación) | Integridad | Modificar un precio en la petición web | Validación en servidor, firmas |
| **R** | *Repudiation* (repudio) | No repudio | «Yo no hice esa transferencia» | Logs de auditoría fiables |
| **I** | *Information disclosure* (revelación) | Confidencialidad | Error que muestra la pila de la base de datos | Cifrado, gestión de errores |
| **D** | *Denial of service* (denegación) | Disponibilidad | Saturar la API | Limitación de tasa, anti-DDoS |
| **E** | *Elevation of privilege* (elevación) | Autorización | Usuario normal accede al panel de administración | Control de acceso en cada petición |

Otros métodos: **PASTA** (orientado a riesgo de negocio), **LINDDUN** (privacidad), **árboles de ataque**. Herramientas: **Microsoft Threat Modeling Tool**, **OWASP Threat Dragon**.

> 🧪 **Práctica 5.2.** Dibuja (en papel o con draw.io) una aplicación sencilla: usuario → web → API → base de datos, con un administrador que entra por VPN. Aplica STRIDE a cada flecha y a cada caja. Propón al menos un control por amenaza.

## Resumen

- Las amenazas dominantes: **robo de credenciales**, **explotación de sistemas expuestos**, **ransomware con doble extorsión**, **phishing** (incluido AiTM), **BEC**, **cadena de suministro**, **insiders** y **APT**.
- El malware se clasifica por su forma de propagarse y su objetivo (gusano, troyano, *loader*, *stealer*, ransomware, *wiper*, rootkit…).
- La **ingeniería social** explota principios psicológicos; se combate con formación, procedimientos y controles técnicos.
- **Cyber Kill Chain** (7 fases) y, sobre todo, **MITRE ATT&CK** (14 tácticas, cientos de técnicas) describen cómo atacan; **D3FEND** cómo defenderse.
- Marcos de defensa: **NIST CSF 2.0** (6 funciones), **CIS Controls v8.1** (18 controles, IG1–IG3), **ISO 27001:2022** (93 controles).
- Normativa: **RGPD**, **NIS2**, **DORA**, **ENS**, **CRA**, **AI Act**.
- **STRIDE** sirve para modelar amenazas de cualquier sistema.

## Autoevaluación

1. ¿Qué diferencia hay entre un gusano y un troyano?
2. ¿Por qué el *loader* es un buen punto para cortar un ataque de ransomware?
3. Clasifica en tácticas de ATT&CK: borrar las instantáneas de volumen; volcar LSASS; usar PsExec contra otro servidor; crear una tarea programada.
4. ¿Qué aporta ATT&CK que no aporte la Cyber Kill Chain?
5. ¿Qué función del NIST CSF 2.0 es nueva respecto a la versión 1.1?
6. ¿En cuánto tiempo debe enviarse la alerta temprana de un incidente significativo según NIS2?
7. ¿Qué lección de Colonial Pipeline aplicarías mañana en cualquier empresa?
8. Aplica STRIDE: un atacante modifica el campo `precio` de una petición al carrito de compra. ¿Qué letra es?

<details>
<summary><strong>Soluciones</strong></summary>

1. El gusano se propaga solo por la red; el troyano necesita engañar al usuario para que lo ejecute.
2. Porque es la primera fase: si lo detectas, impides la llegada de las cargas posteriores (robo de credenciales, movimiento lateral, ransomware).
3. Impact (T1490); Credential Access (T1003.001); Lateral Movement (T1021.002 / T1569.002); Persistence (T1053.005, también Execution).
4. Detalle de lo que ocurre dentro de la red (escalada, credenciales, movimiento lateral), técnicas concretas con identificadores, grupos, software, mitigaciones y detecciones.
5. **Govern** (Gobernar).
6. En **24 horas** (notificación completa en 72 h e informe final en un mes).
7. MFA en todos los accesos remotos y revisión/desactivación de cuentas inactivas.
8. **T** — *Tampering* (manipulación de datos).
</details>

## Referencias

- MITRE ATT&CK: <https://attack.mitre.org> · D3FEND: <https://d3fend.mitre.org>
- Lockheed Martin, *Cyber Kill Chain*.
- NIST CSF 2.0 (NIST CSWP 29).
- CIS Critical Security Controls v8.1: <https://www.cisecurity.org/controls>
- ENISA *Threat Landscape* (anual) · Verizon *DBIR* (anual) · Mandiant *M-Trends* (anual).
- CCN-CERT, *Ciberamenazas y Tendencias* (anual) · INCIBE, *Balance de ciberseguridad*.
- Adam Shostack, *Threat Modeling: Designing for Security*.
- Directiva (UE) 2022/2555 (NIS2); Reglamento (UE) 2022/2554 (DORA); Real Decreto 311/2022 (ENS).
