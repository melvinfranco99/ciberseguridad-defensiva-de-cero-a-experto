# Capítulo 30. Threat hunting e inteligencia de amenazas (CTI)

**Nivel:** 🟠 Avanzado → 🔴 Experto · **Tiempo estimado:** 14 horas · **Certificaciones relacionadas:** **GCTI** (Cyber Threat Intelligence), **GCIA**, eCTHP (INE), CTIA (EC-Council), CCTHP, CRTIA (CREST), MAD20 ATT&CK

## Lo que aprenderás

- Qué es la **inteligencia de amenazas**: niveles (estratégica, operacional, táctica, técnica) y el **ciclo de inteligencia**.
- Modelos de análisis: **Modelo Diamante**, **ATT&CK** para perfilar adversarios, **Kill Chain**.
- **Fuentes** de CTI, **OSINT**, plataformas (**MISP**, **OpenCTI**), estándares (**STIX/TAXII**), compartir (**TLP**, ISAC/CERT).
- **Threat hunting**: proactivo, basado en hipótesis; modelos de madurez; metodologías (**PEAK**, TaHiTI).
- Técnicas de hunting: **apilamiento** (*stacking*), análisis de frecuencias, líneas base, agrupación, valores atípicos.
- Hunts prácticos con consultas reales.

> 💡 **Analogía.** Las **alertas** son las alarmas de un edificio: avisan cuando alguien rompe una ventana conocida. El **threat hunter** es el **guardia de seguridad que hace la ronda** buscando lo que las alarmas no ven: una puerta que debería estar cerrada y está entreabierta, una caja que no estaba ayer, alguien con uniforme de mantenimiento al que nadie ha llamado. Y la **inteligencia de amenazas** es el **parte de la policía** que le dice qué bandas operan en el barrio y cómo suelen entrar, para saber **dónde mirar**.

---

## Parte A — Inteligencia de amenazas

## 30.1 Niveles de inteligencia

| Nivel | Audiencia | Pregunta | Ejemplo | Horizonte |
|---|---|---|---|---|
| **Estratégica** | Dirección, comité de riesgos | ¿Quién nos atacaría y por qué? ¿Qué riesgo supone para el negocio? | «Los grupos de ransomware atacan cada vez más a fabricantes de nuestro tamaño en Europa» | Meses–años |
| **Operacional** | Responsables del SOC, CSIRT | ¿Qué campañas están activas contra nuestro sector? ¿Cómo operan? | «Campaña de phishing con facturas suplantando a proveedores logísticos, que entrega un loader y luego ransomware X» | Semanas |
| **Táctica** | Analistas, ingenieros de detección, *hunters* | ¿Qué **TTP** usan? | «Usan `rclone` para exfiltrar a MEGA y desactivan Defender con un driver vulnerable concreto» | Días–semanas |
| **Técnica** | SOC, herramientas automáticas | ¿Qué **IOC** bloquear? | Hashes, IPs, dominios, URLs | Horas–días |

### El ciclo de inteligencia

```mermaid
flowchart LR
    A[1 · Dirección<br/>requisitos de inteligencia<br/>¿qué necesitamos saber?] --> B[2 · Recolección<br/>fuentes abiertas, comerciales,<br/>internas, compartidas]
    B --> C[3 · Procesamiento<br/>normalizar, traducir,<br/>deduplicar]
    C --> D[4 · Análisis<br/>contexto, relevancia,<br/>confianza]
    D --> E[5 · Difusión<br/>al público adecuado<br/>en el formato adecuado]
    E --> F[6 · Retroalimentación<br/>¿fue útil?]
    F --> A
```

> 📌 **Clave.** Inteligencia **no es una lista de IOC**. Un *feed* de 500.000 IPs maliciosas sin contexto genera ruido y falsos positivos. La inteligencia útil responde a **requisitos concretos** de tu organización (PIR, *Priority Intelligence Requirements*): «¿qué grupos atacan al sector sanitario español y con qué técnicas de acceso inicial?».

---

## 30.2 Modelos de análisis

### Modelo Diamante

![Modelo Diamante de análisis de intrusiones](img/modelo-diamante.svg)

Cada evento de intrusión tiene cuatro vértices relacionados: **Adversario**, **Capacidad** (herramientas, malware, exploits), **Infraestructura** (IPs, dominios, servidores C2) y **Víctima**. Permite **pivotar**: desde una IP de infraestructura, encontrar otros dominios del mismo adversario; desde un malware (capacidad), otras víctimas.

### Perfilar a un adversario con ATT&CK

| Grupo (ejemplo) | Motivación | Técnicas destacadas (muestra) |
|---|---|---|
| **APT29** (Midnight Blizzard, Rusia) | Espionaje | Password spraying, abuso de OAuth y apps cloud, cadena de suministro (SolarWinds) |
| **APT28** (Fancy Bear/Forest Blizzard, Rusia) | Espionaje | Phishing, explotación de routers y de Outlook (CVE-2023-23397) |
| **Lazarus** (Corea del Norte) | Financiera y espionaje | Ofertas de trabajo falsas, paquetes maliciosos para desarrolladores, robo de criptomonedas; trabajadores TI infiltrados |
| **Volt Typhoon** (China) | Preposicionamiento en infraestructuras críticas | ***Living off the land***: casi sin malware, con herramientas nativas (`netsh`, `wmic`, `ntdsutil`), routers SOHO como proxys |
| **Scattered Spider** (Octo Tempest) | Financiera (extorsión) | **Ingeniería social al servicio técnico**, SIM swapping, fatiga de MFA, ataques a Okta/Entra, ransomware en ESXi |
| **Grupos de ransomware como servicio** (LockBit, Akira, Qilin, Play, BlackBasta…) | Financiera | Acceso a VPN sin MFA o explotada, RMM, Kerberoasting, `rclone`, BYOVD, cifrado de ESXi |

> 💡 Los nombres cambian según el proveedor (Microsoft usa nombres de fenómenos meteorológicos, CrowdStrike animales, Mandiant números APT/UNC/FIN). MITRE ATT&CK recoge las equivalencias en cada ficha de **Groups**.

---

## 30.3 Fuentes, plataformas y estándares

| Tipo | Ejemplos |
|---|---|
| **Gubernamentales / CERT** | **INCIBE-CERT**, **CCN-CERT** (informes, **REYES**, **LUCIA**), **CISA** (avisos, **KEV**), NCSC (UK), ENISA, CERT-EU |
| **Comunidades y abiertas** | **abuse.ch** (URLhaus, MalwareBazaar, ThreatFox, Feodo Tracker), **AlienVault OTX**, **MISP communities**, GreyNoise (ruido de Internet), Shodan/Censys (exposición), **VirusTotal** (comunidad) |
| **Informes de proveedores** | Mandiant M-Trends, CrowdStrike Global Threat Report, Microsoft Digital Defense Report, Verizon DBIR, Red Canary, Sophos Active Adversary, The DFIR Report |
| **Sectoriales (ISAC)** | FS-ISAC (finanzas), Health-ISAC, ISAC de energía; en España, grupos sectoriales coordinados por INCIBE/CCN |
| **Comerciales** | Google Threat Intelligence (Mandiant + VirusTotal), Recorded Future, CrowdStrike, Microsoft Defender TI, Intel 471, Flashpoint |
| **Internas** | Tus propios incidentes, alertas, phishing reportado: **la inteligencia más relevante es la tuya** |

### Plataformas (TIP)

| Plataforma | Descripción |
|---|---|
| **MISP** (open source, CIRCL) | Compartir y gestionar IOC y eventos; taxonomías, galaxias (grupos, malware, ATT&CK), sincronización entre organizaciones; exportación a SIEM/IDS |
| **OpenCTI** (open source, Filigran) | Grafo de conocimiento basado en **STIX 2.1**: actores, campañas, malware, TTP, indicadores, con conectores a decenas de fuentes |
| Comerciales | ThreatConnect, Anomali, EclecticIQ, ThreatQ |

### Estándares

| Estándar | Función |
|---|---|
| **STIX 2.1** | Formato JSON para representar objetos de inteligencia (Indicator, Malware, Threat Actor, Attack Pattern, Relationship…) |
| **TAXII 2.1** | Protocolo para **intercambiar** STIX (servidores y colecciones) |
| **TLP 2.0** (*Traffic Light Protocol*) | Etiquetas de difusión: **TLP:RED** (solo destinatarios), **TLP:AMBER** (organización, y **AMBER+STRICT**: solo la organización), **TLP:GREEN** (comunidad), **TLP:CLEAR** (público) |
| **PAP** (*Permissible Actions Protocol*) | Qué acciones se permiten con la información (p. ej., no consultar el IOC en servicios públicos para no alertar al atacante) |
| **Sigma, YARA, Suricata** | Detecciones compartibles |

```json
{
  "type": "indicator",
  "spec_version": "2.1",
  "id": "indicator--4f1c4d1e-7b2a-4a3b-9c5d-0e1f2a3b4c5d",
  "created": "2026-12-07T09:00:00.000Z",
  "modified": "2026-12-07T09:00:00.000Z",
  "name": "Dominio C2 de la campaña de facturas falsas",
  "pattern": "[domain-name:value = 'update-cdn-check.com']",
  "pattern_type": "stix",
  "valid_from": "2026-12-07T09:00:00Z",
  "valid_until": "2027-01-07T09:00:00Z",
  "labels": ["malicious-activity"],
  "object_marking_refs": ["marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"]
}
```

> 📌 El `marking-definition` del ejemplo es el identificador predefinido de **TLP:GREEN** que incluye la especificación STIX 2.1 (basada en TLP 1.0); para las etiquetas de TLP 2.0 se usan definiciones de marcado adicionales publicadas por OASIS/FIRST. Fíjate también en `valid_until`: **los IOC caducan**; un dominio malicioso hoy puede ser legítimo dentro de un año.

### OSINT para defensores

| Recurso | Uso |
|---|---|
| **VirusTotal**, **MalwareBazaar**, **Hybrid Analysis** | Reputación y análisis de ficheros |
| **urlscan.io**, **URLhaus** | URLs |
| **Shodan**, **Censys**, **FOFA** | Exposición de tus activos y de infraestructura de atacantes (por ejemplo, servidores con certificados por defecto de Cobalt Strike) |
| **crt.sh**, **SecurityTrails**, **DNSDumpster**, **RiskIQ/Defender TI** | Certificados, DNS pasivo, subdominios |
| **GreyNoise** | ¿Esta IP te ataca a ti o escanea todo Internet? |
| **AbuseIPDB** | Reputación de IPs reportadas |
| **Have I Been Pwned** (dominios) | Credenciales de tu dominio en filtraciones |
| **CyberChef** | Decodificar, transformar, extraer IOC |

> ⚠️ **OPSEC.** Consultar un IOC en servicios públicos puede **revelar al atacante** que lo has descubierto (algunos vigilan VirusTotal para saber si sus muestras han sido detectadas). Para casos sensibles, usa búsquedas (no subidas), servicios privados o tu propia infraestructura, y respeta el **PAP**.

---

## Parte B — Threat hunting

## 30.4 Qué es (y qué no es) el hunting

**Threat hunting** es la **búsqueda proactiva e iterativa** de amenazas que han **evadido** las defensas existentes, partiendo de la premisa de que **el compromiso ya ha ocurrido** (*assume breach*).

| No es | Sí es |
|---|---|
| Revisar alertas (eso es triaje) | Buscar lo que **no** generó alerta |
| Lanzar un IOC de una lista (*IOC sweep*) | Investigar **comportamientos** a partir de hipótesis (aunque los barridos de IOC tienen su lugar) |
| Algo esporádico «cuando hay tiempo» | Un proceso con método, documentado, que **produce detecciones nuevas** |

### Modelo de madurez de hunting (HMM, Sqrrl)

| Nivel | Descripción |
|---|---|
| **HMM0 – Inicial** | Solo alertas automáticas |
| **HMM1 – Mínimo** | Búsquedas de IOC de inteligencia |
| **HMM2 – Procedimental** | Sigue procedimientos de hunting creados por otros |
| **HMM3 – Innovador** | Crea sus propios procedimientos basados en hipótesis y análisis de datos |
| **HMM4 – Líder** | Automatiza los hunts exitosos convirtiéndolos en detecciones |

### Metodología PEAK

**PEAK** (*Prepare, Execute, Act with Knowledge*, Splunk SURGe, 2023) distingue tres tipos de hunt:

| Tipo | Punto de partida | Ejemplo |
|---|---|---|
| **Basado en hipótesis** | Una suposición comprobable sobre el comportamiento de un adversario | «Si un atacante hizo Kerberoasting, veremos peticiones TGS con cifrado RC4 para muchas SPN desde una misma cuenta en poco tiempo» |
| **Basado en línea base** (*baseline*) | Entender lo normal para encontrar lo anormal | «¿Qué procesos padre lanzan PowerShell en nuestra organización?» |
| **Basado en modelos** (*model-assisted*, M-ATH) | Algoritmos/ML que destacan anomalías | Detección de beaconing por periodicidad |

Cada hunt sigue: **Preparar** (tema, investigación, hipótesis, datos necesarios) → **Ejecutar** (recoger, analizar, refinar, escalar si se encuentra algo) → **Actuar** (documentar, crear detecciones, comunicar, mejorar visibilidad).

![Ciclo de un hunt basado en hipótesis](img/ciclo-hunting.svg)

---

## 30.5 Técnicas de análisis

| Técnica | Idea | Ejemplo |
|---|---|---|
| **Apilamiento (*stacking*) / frecuencia** | Contar valores y mirar **los menos frecuentes** (*long tail*): lo malicioso suele ser raro | Rutas de ejecutables de servicios en toda la flota: el que solo aparece en 1 equipo |
| **Agrupación** (*clustering*) | Agrupar comportamientos similares | Líneas de comandos parecidas con distintos parámetros |
| **Línea base y desviación** | Comparar con lo normal histórico | Un usuario que nunca usa RDP y hoy se conecta a 15 servidores |
| **Valores atípicos estadísticos** | Desviación estándar, percentiles, z-score | Volumen de subida de un equipo 10× superior a su media |
| **Búsqueda de secuencias** | Eventos encadenados en un orden y ventana | Office → script → conexión → tarea programada |
| **Visualización** | Gráficos de tiempo, grafos de relaciones | Picos de autenticación de madrugada |
| **Análisis de periodicidad** | Intervalos regulares | Beaconing (cap. 14, RITA) |

```kql
// STACKING: ejecutables que corren como servicio, de rutas poco comunes, en pocos equipos
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName =~ "services.exe"
| summarize Equipos = dcount(DeviceName), Ejemplo = any(ProcessCommandLine) by FolderPath
| where Equipos <= 2
| order by Equipos asc
```

```spl
| tstats count dc(host) AS equipos FROM datamodel=Endpoint.Processes WHERE Processes.parent_process_name="services.exe" BY Processes.process_path
| where equipos <= 2
| sort equipos
```

---

## 30.6 Biblioteca de hunts

| # | Hipótesis | Datos | Consulta / idea | ATT&CK |
|---|---|---|---|---|
| 1 | Un atacante usa **herramientas de acceso remoto** no autorizadas para persistir | EDR (procesos, red), DNS, proxy | Procesos o dominios de AnyDesk, ScreenConnect, Atera, Splashtop, TeamViewer, NetSupport fuera de la herramienta corporativa | T1219 |
| 2 | Hay **cuentas nuevas** con privilegios creadas fuera del procedimiento | 4720, 4728/4732/4756, AuditLogs de Entra | Altas en grupos privilegiados sin ticket asociado | T1136, T1098 |
| 3 | Se ha hecho **Kerberoasting** | 4769 | Muchas peticiones TGS con cifrado 0x17 desde una cuenta | T1558.003 |
| 4 | Hay **persistencia** en claves Run apuntando a rutas de usuario | Sysmon 13, registro | Valores Run con `AppData`, `Temp`, `Public`, `ProgramData` | T1547.001 |
| 5 | Se **exfiltran** datos con utilidades de sincronización | EDR, proxy, flujos | `rclone`, `restic`, `megacmd`, `winscp` + volumen saliente | T1567, T1048 |
| 6 | Existen **web shells** en servidores web | EDR, FIM, logs web | Procesos hijos de `w3wp.exe`/`httpd`/`php-fpm` | T1505.003 |
| 7 | Se usan **LOLBins** para descargar o ejecutar | EDR | `certutil -urlcache`, `bitsadmin /transfer`, `mshta http`, `regsvr32 /i:http` | T1105, T1218 |
| 8 | Hay **beaconing** desde algún equipo | Zeek/proxy/flujos | Periodicidad (RITA), dominios jóvenes | T1071 |
| 9 | Alguien **lee LSASS** | Sysmon 10, EDR | Accesos con `GrantedAccess` de lectura de memoria desde procesos no habituales | T1003.001 |
| 10 | Hay **reglas de buzón** maliciosas | UAL | Reglas con palabras de pago o carpetas raras (cap. 21) | T1564.008 |
| 11 | Hay **claves de acceso cloud** usadas desde fuera de la organización | CloudTrail | `accessKeyId` usados desde IPs/ASN no corporativos | T1078.004 |
| 12 | Se **borraron logs** o instantáneas | 1102, 104, Sysmon 1 | `wevtutil cl`, `vssadmin delete shadows`, `wbadmin delete` | T1070.001, T1490 |

```kql
// Hunt 1: herramientas RMM no autorizadas (ajusta la lista a tu herramienta corporativa)
let rmm_procesos = dynamic(["anydesk.exe","screenconnect.clientservice.exe","atera_agent.exe","splashtop","teamviewer.exe","client32.exe","rustdesk.exe","quickassist.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName has_any (rmm_procesos) or ProcessVersionInfoProductName has_any ("AnyDesk","ScreenConnect","Atera","Splashtop","TeamViewer","NetSupport","RustDesk")
| summarize Primero = min(Timestamp), Ultimo = max(Timestamp), Equipos = dcount(DeviceName), Lista = make_set(DeviceName, 20) by FileName, ProcessVersionInfoProductName
| order by Equipos asc
```

```kql
// Hunt 5: utilidades de sincronización/exfiltración
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("rclone.exe","restic.exe","megacmd.exe","megasync.exe") or ProcessCommandLine has_any ("rclone", " copy ", "mega:", "--transfers")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

![Resultado de un hunt de herramientas de acceso remoto](capturas/hunt-rmm.svg)

### Documentar el hunt

```text
Hunt ID: H-2026-031                    Hunter: [ ]          Fechas: [ ]
Tema / motivación: informe de CTI sobre grupo X que usa RMM para persistencia (TLP:GREEN)
Hipótesis: «Si el grupo X ha comprometido algún equipo, encontraremos binarios de RMM no
           corporativos ejecutándose o comunicándose con sus dominios en los últimos 30 días»
Técnicas ATT&CK: T1219
Datos: DeviceProcessEvents, DeviceNetworkEvents, DNS (30 días)
Consultas: [enlaces / texto]
Resultados: 3 equipos con AnyDesk (2 justificados por soporte de proveedor, 1 sin justificación → INC-0431)
Acciones: incidente abierto; nueva regla de detección D-112; propuesta de bloqueo por App Control
Lecciones / huecos de visibilidad: no tenemos DNS de los equipos en teletrabajo → solicitar
```

> 📌 **Clave.** Un hunt **sin hallazgos también es valioso**: confirma la ausencia (con cierta confianza) de esa técnica, descubre **huecos de visibilidad** y, sobre todo, debe terminar en **detecciones automáticas** para no tener que repetirlo a mano.

## 30.7 Práctica integrada

> 🧪 **Práctica 30.1 — MISP u OpenCTI.** Despliega **OpenCTI** (Docker) o **MISP** en tu laboratorio, conecta fuentes abiertas (abuse.ch, CISA KEV, MITRE ATT&CK) y crea el perfil de un grupo que ataque a tu sector: TTP, malware, IOC recientes. Exporta los IOC de alta confianza a tu SIEM o a Suricata.

> 🧪 **Práctica 30.2 — Hunts en el laboratorio.** Ejecuta en tu laboratorio, sin mirar, un conjunto aleatorio de cinco *atomics* (pide a un compañero que los elija, o usa un script que los seleccione al azar). Después, aplica los hunts 1–12 y documenta cuáles encontraste, cuáles no y por qué.

> 🧪 **Práctica 30.3 — De informe a detección.** Elige un informe reciente de **The DFIR Report**. Extrae las TTP, mapea a ATT&CK, decide qué podrías detectar con tus datos y escribe dos reglas Sigma y una hipótesis de hunting. Esta es exactamente la tarea diaria de un *threat hunter*.

## Resumen

- CTI en cuatro niveles (**estratégico, operacional, táctico, técnico**) y un **ciclo** guiado por **requisitos**.
- Modelos: **Diamante** (adversario, capacidad, infraestructura, víctima) y **ATT&CK** para perfilar grupos.
- Fuentes: CERT, comunidades (abuse.ch, OTX), informes, ISAC, comerciales y **las tuyas**; plataformas **MISP/OpenCTI**; **STIX/TAXII**, **TLP 2.0**, PAP; OSINT con OPSEC.
- **Hunting**: proactivo, *assume breach*, basado en hipótesis/líneas base/modelos (**PEAK**); técnicas de **stacking**, línea base, secuencias, periodicidad.
- Cada hunt se documenta y termina en **detecciones** y mejoras de visibilidad.

## Autoevaluación

1. ¿Qué diferencia hay entre inteligencia táctica y técnica?
2. ¿Por qué un feed masivo de IOC sin contexto puede ser contraproducente?
3. ¿Qué cuatro vértices tiene el Modelo Diamante?
4. ¿Qué significa TLP:AMBER+STRICT?
5. Formula una hipótesis de hunting para detectar exfiltración.
6. ¿En qué consiste el *stacking* y por qué funciona?
7. ¿Qué debería producir siempre un hunt, aunque no encuentre nada malicioso?

<details>
<summary><strong>Soluciones</strong></summary>

1. La táctica describe **TTP** (cómo opera el adversario); la técnica, **indicadores concretos** (hashes, IPs, dominios).
2. Porque genera muchos falsos positivos, caduca rápido, no se relaciona con tus amenazas reales y consume recursos del SIEM y del analista.
3. Adversario, capacidad, infraestructura y víctima.
4. La información solo puede compartirse dentro de la organización del destinatario (no con sus clientes o proveedores).
5. Ejemplo: «Si un atacante exfiltró datos, veremos procesos de sincronización (rclone, MEGA) o un equipo con un volumen de subida muy superior a su línea base hacia servicios de almacenamiento en la nube en los últimos 30 días».
6. Contar la frecuencia de un atributo en todo el entorno y examinar los valores menos frecuentes; lo malicioso suele ser raro frente a lo legítimo, que se repite en muchos equipos.
7. Documentación (incluyendo los huecos de visibilidad encontrados) y, cuando sea posible, nuevas detecciones automáticas o mejoras de registro.
</details>

## Referencias

- Sergio Caltagirone, Andrew Pendergast, Christopher Betz, *The Diamond Model of Intrusion Analysis* (2013).
- Splunk SURGe, *The PEAK Threat Hunting Framework* (2023); TaHiTI (bancos neerlandeses).
- MITRE ATT&CK Groups; *ATT&CK for CTI* training.
- FIRST, *TLP 2.0*; OASIS, STIX 2.1/TAXII 2.1.
- MISP: <https://www.misp-project.org> · OpenCTI: <https://filigran.io>
- CCN-CERT, informes de ciberamenazas y tendencias; ENISA Threat Landscape.
- Scott J. Roberts y Rebekah Brown, *Intelligence-Driven Incident Response* (2.ª ed.).
