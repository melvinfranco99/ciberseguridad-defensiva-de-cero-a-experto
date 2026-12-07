# Capítulo 25. Logs y SIEM: recoger, normalizar, consultar

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 16 horas · **Certificaciones relacionadas:** CySA+, BTL1, **SC-200**, **Splunk Core Certified User/Power User**, Splunk Enterprise Security Certified Admin, Elastic Certified Analyst/Engineer, GCDA (SANS SEC555)

## Lo que aprenderás

- El **ciclo de vida de un log**: generación, recogida, transporte, parseo, normalización, almacenamiento, consulta, retención.
- Qué registrar (**fuentes prioritarias**) y cómo dimensionar.
- Formatos y estándares: **syslog**, **CEF/LEEF**, **JSON**, **ECS**, **OCSF**, **ASIM**.
- Arquitectura de un **SIEM** y comparación de plataformas (**Splunk, Microsoft Sentinel, Elastic, Wazuh, Google SecOps, QRadar**…).
- Los tres lenguajes de consulta más demandados: **KQL**, **SPL** y **ES|QL/EQL**, con equivalencias.
- **Correlación**, enriquecimiento, *dashboards*, retención y costes, y el modelo de **data lake / pipelines** de seguridad.

> 💡 **Analogía.** El SIEM es la **sala de control de las cámaras** de un centro comercial. Las cámaras (fuentes de logs) graban en distintos formatos; la sala recibe todas las señales, **las pone en la misma pantalla con la misma hora** (normalización y sincronización), permite **buscar** «todas las veces que pasó alguien con chaqueta roja» (consultas) y **hace sonar una alarma** cuando ve un patrón sospechoso (correlación). Una sala con cámaras apuntando al techo, sin hora o sin nadie mirando no sirve de nada.

---

## 25.1 El ciclo de vida de un log

```mermaid
flowchart LR
    G[1 · Generación<br/>SO, apps, red, nube] --> C[2 · Recogida<br/>agentes, syslog, APIs]
    C --> T[3 · Transporte<br/>cifrado, con búfer]
    T --> P[4 · Parseo y<br/>normalización<br/>ECS / OCSF / ASIM]
    P --> E[5 · Enriquecimiento<br/>GeoIP, CTI, activos,<br/>identidades]
    E --> S[6 · Almacenamiento<br/>caliente / frío / archivo]
    S --> Q[7 · Consulta, detección,<br/>dashboards, hunting]
    S --> R[8 · Retención y<br/>borrado]
```

| Fase | Preguntas clave |
|---|---|
| Generación | ¿Está **activado** el registro que necesito (auditoría avanzada, Sysmon, PowerShell, auditd, logs de datos en la nube)? |
| Recogida | ¿Agente (Wazuh, Elastic Agent, Splunk UF, Azure Monitor Agent, Cribl Edge, Fluent Bit, NXLog) o sin agente (syslog, WEF, APIs)? |
| Transporte | ¿Cifrado (TLS)? ¿Qué pasa si se cae el SIEM (búfer, colas como Kafka)? |
| Parseo | ¿Se extraen bien los campos? ¿Hay un *parser* para cada fuente? |
| Tiempo | ¿Todos los sistemas tienen **NTP** y zonas horarias coherentes (mejor **UTC**)? |
| Integridad | ¿Puede un atacante borrar o alterar los logs? (Envío inmediato fuera del host, almacenamiento inmutable) |
| Retención | ¿Cuánto tiempo y dónde, según normativa (ENS, NIS2, PCI DSS: 1 año con 3 meses disponibles inmediatamente) y necesidades de investigación? |

> 📌 **Clave — el tiempo.** El *dwell time* (tiempo que un atacante permanece sin ser detectado) se mide en días o semanas; en incidentes graves, en meses. Si solo guardas 7 días de logs, **no podrás reconstruir** cómo entró. Una regla práctica: **90 días en caliente** (consultables rápido) y **1 año o más en frío/archivo**, ajustando por fuente y normativa.

---

## 25.2 Qué registrar: fuentes prioritarias

| Prioridad | Fuente | Por qué |
|---|---|---|
| 🔴 **1** | **Identidad**: controladores de dominio (4624/4625/4768/4769/4776/4720/4728/4732…), Entra ID (sign-ins, audit), IdP, MFA, VPN | Casi todos los ataques usan credenciales |
| 🔴 **1** | **EDR / telemetría de endpoints** (o Sysmon + logs de PowerShell en su defecto) | Ejecución, persistencia, movimiento lateral |
| 🔴 **1** | **Plano de control de la nube** (CloudTrail, Activity Log, Audit Logs) y de SaaS críticos (M365 UAL, Google Workspace) | La nube se ataca por la API |
| 🟠 **2** | **Perímetro**: firewall, proxy/SWG, DNS, VPN, WAF, correo (pasarela) | Entrada, C2, exfiltración |
| 🟠 **2** | **Servidores críticos** y bases de datos | Las «joyas de la corona» |
| 🟡 **3** | NetFlow/Zeek, NDR | Visibilidad de red |
| 🟡 **3** | Aplicaciones de negocio (ERP, banca, historiales clínicos) | Fraude, abuso interno |
| 🟡 **3** | Herramientas de seguridad (antivirus, DLP, gestión de vulnerabilidades, PAM) | Contexto y correlación |

> 💡 **Consejo.** No empieces por «enviarlo todo»: empieza por **los casos de uso** (¿qué quiero detectar?) y deriva de ellos qué fuentes y qué campos necesitas. Así controlas el coste y el ruido. Usa **MITRE ATT&CK Data Sources / Data Components** para ver qué fuente cubre qué técnicas.

### Dimensionar: EPS y GB/día

| Fuente | Volumen orientativo |
|---|---|
| Estación de trabajo Windows con Sysmon bien filtrado | 5–20 MB/día |
| Controlador de dominio | 0,5–5 GB/día (según usuarios) |
| Firewall perimetral de una empresa mediana | 5–50 GB/día |
| Proxy web | 1–20 GB/día |
| EDR (telemetría completa) | Varía mucho; por lo general, el mayor volumen |

**EPS** (eventos por segundo) y **GB/día** determinan el coste de licencias (Splunk, Sentinel y Google SecOps cobran por ingesta o por modelo de capacidad) y el hardware. Filtra lo que no aporta (eventos de depuración, duplicados), pero **nunca** a costa de perder lo necesario para investigar.

---

## 25.3 Formatos y normalización

| Formato | Ejemplo / uso |
|---|---|
| **Syslog** (RFC 3164 «BSD» y **RFC 5424**) | `<34>1 2026-12-07T10:41:31.112Z srv-lnx01 sshd 2412 - - Failed password for root from 203.0.113.77 port 51122 ssh2`. Transporte UDP/TCP 514, **TLS 6514** |
| **CEF** (ArcSight) / **LEEF** (QRadar) | `CEF:0|Fortinet|FortiGate|7.4|0001|traffic denied|5|src=203.0.113.77 dst=10.10.0.30 dpt=22 act=deny` |
| **JSON** | El estándar de facto moderno (CloudTrail, Entra ID, EDR, Zeek, Suricata `eve.json`) |
| **Windows Event Log (EVTX)** | XML binario; se recoge con agentes o **WEF** (*Windows Event Forwarding*) |

### Modelos de normalización

Cada fuente llama distinto a lo mismo: `src`, `src_ip`, `SourceIp`, `IpAddress`, `client.ip`, `id.orig_h`… Normalizar permite escribir **una** detección para todas las fuentes.

| Modelo | Plataforma | Ejemplo de campo «IP de origen» |
|---|---|---|
| **ECS** (*Elastic Common Schema*) | Elastic, y base de OpenTelemetry Semantic Conventions | `source.ip` |
| **OCSF** (*Open Cybersecurity Schema Framework*) | AWS Security Lake, Splunk, muchos fabricantes | `src_endpoint.ip` |
| **ASIM** (*Advanced Security Information Model*) | Microsoft Sentinel | `SrcIpAddr` |
| **CIM** (*Common Information Model*) | Splunk | `src` / `src_ip` |
| **UDM** (*Unified Data Model*) | Google Security Operations | `principal.ip` |

---

## 25.4 Plataformas SIEM

![Arquitectura de un SIEM moderno](img/siem-arquitectura.svg)

| Plataforma | Modelo | Lenguaje | Puntos fuertes | A tener en cuenta |
|---|---|---|---|---|
| **Splunk Enterprise / Cloud + Enterprise Security** (Cisco) | Software o SaaS | **SPL** | Muy potente y flexible, enorme ecosistema, el más extendido en grandes empresas | Coste |
| **Microsoft Sentinel** | SaaS en Azure (cada vez más integrado en el portal de Defender) | **KQL** | Integración nativa con Microsoft 365/Defender/Entra, conectores, SOAR (Logic Apps), *data lake* | Coste por ingesta (con niveles *Analytics*, *Basic*, *Auxiliary/data lake*) |
| **Elastic Security** | Open source/gratuito básico, comercial y SaaS | **KQL de Kibana**, **EQL**, **ES\|QL**, Lucene | Flexible, gratuito para empezar, reglas de detección abiertas, EDR propio | Operar un clúster grande requiere experiencia |
| **Wazuh** | Open source | Consultas de OpenSearch/DQL + reglas XML | Gratuito, XDR/SIEM con agente, FIM, SCA, vulnerabilidades, cumplimiento | Escalado y búsquedas avanzadas más limitadas |
| **Google Security Operations** (Chronicle) | SaaS | **YARA-L 2.0** (reglas), UDM search | Ingesta masiva con retención larga, inteligencia de Google/Mandiant | Modelo de datos propio |
| **IBM QRadar** (SaaS adquirido por Palo Alto en 2024–2025, con migración a **Cortex XSIAM**) | On-prem y SaaS | **AQL** | Muy implantado en banca y sector público | Hoja de ruta en transición |
| **Otros** | Exabeam, Securonix, Sumo Logic, LogRhythm, Graylog, OpenSearch Security Analytics, Datadog Cloud SIEM, CrowdStrike Falcon Next-Gen SIEM, SentinelOne AI SIEM | | | |

> 📌 **Tendencia: pipelines y data lakes.** Muchas organizaciones ponen una **capa de pipeline** (Cribl, Tenzir, Vector, Logstash, Fluent Bit, Edge Delta) delante del SIEM para **filtrar, transformar, enrutar** (lo crítico al SIEM, el resto a un almacén barato) y separar almacenamiento de análisis (*data lake* de seguridad en S3/ADLS/BigQuery en formato abierto como OCSF/Parquet).

---

## 25.5 Los lenguajes de consulta

### KQL (Kusto Query Language) — Sentinel, Defender XDR, Azure Data Explorer

Se lee **de arriba abajo**: una tabla y una cadena de operadores separados por `|`.

```kql
SecurityEvent                                   // tabla
| where TimeGenerated > ago(24h)                // filtrar por tiempo (¡siempre primero!)
| where EventID == 4625                         // inicios de sesión fallidos
| summarize Fallos = count(), Cuentas = dcount(TargetUserName) by IpAddress, bin(TimeGenerated, 1h)
| where Fallos > 20
| order by Fallos desc
| take 20
```

| Operador | Para qué |
|---|---|
| `where` | Filtrar |
| `project` / `project-away` / `extend` | Elegir / quitar / crear columnas |
| `summarize … by` | Agregar (`count()`, `dcount()`, `make_set()`, `arg_max()`) |
| `bin()` | Agrupar por intervalos de tiempo |
| `join kind=inner/leftouter/leftanti` | Unir tablas |
| `parse` / `extract()` / `parse_json()` / `parse_xml()` | Extraer campos |
| `has` / `contains` / `startswith` / `matches regex` | Búsqueda de texto (`has` es mucho más rápido: busca términos completos) |
| `let` | Variables y listas |
| `render timechart` | Gráficos |
| `externaldata` / *watchlists* | Listas externas (IOC, activos críticos) |

### SPL (Search Processing Language) — Splunk

```spl
index=wineventlog sourcetype="WinEventLog:Security" EventCode=4625 earliest=-24h
| bin _time span=1h
| stats count AS fallos dc(TargetUserName) AS cuentas BY src_ip, _time
| where fallos > 20
| sort - fallos
| head 20
```

| Comando SPL | Para qué |
|---|---|
| `search` (implícito) / `where` | Filtrar |
| `table` / `fields` / `eval` / `rename` | Columnas |
| `stats … BY` / `timechart` / `chart` | Agregar |
| `rex` | Extraer con expresiones regulares |
| `lookup` / `inputlookup` | Tablas de referencia (IOC, activos) |
| `transaction` / `streamstats` / `eventstats` | Agrupar eventos relacionados, estadísticas acumuladas |
| `tstats` (con modelos de datos acelerados) | Consultas muy rápidas sobre CIM |

### ES|QL y EQL — Elastic

```esql
FROM logs-system.security-*
| WHERE @timestamp > NOW() - 24 hours AND event.code == "4625"
| STATS fallos = COUNT(*), cuentas = COUNT_DISTINCT(user.name) BY source.ip
| WHERE fallos > 20
| SORT fallos DESC
| LIMIT 20
```

**EQL** (*Event Query Language*) brilla en **secuencias**:

```eql
sequence by host.id with maxspan=5m
  [process where process.name == "WINWORD.EXE"]
  [process where process.parent.name == "WINWORD.EXE" and process.name in ("powershell.exe", "cmd.exe", "wscript.exe")]
  [network where process.name == "powershell.exe" and destination.port in (80, 443)]
```

### Tabla de equivalencias

| Necesidad | KQL | SPL | ES\|QL |
|---|---|---|---|
| Filtrar | `where X == "a"` | `X="a"` o `where X="a"` | `WHERE X == "a"` |
| Columnas | `project a, b` | `table a b` | `KEEP a, b` |
| Nueva columna | `extend c = a + b` | `eval c = a + b` | `EVAL c = a + b` |
| Contar por | `summarize count() by a` | `stats count by a` | `STATS COUNT(*) BY a` |
| Valores distintos | `dcount(a)` | `dc(a)` | `COUNT_DISTINCT(a)` |
| Ordenar | `order by c desc` | `sort - c` | `SORT c DESC` |
| Limitar | `take 10` | `head 10` | `LIMIT 10` |
| Serie temporal | `summarize count() by bin(TimeGenerated, 1h)` | `timechart span=1h count` | `STATS COUNT(*) BY BUCKET(@timestamp, 1 hour)` |
| Regex | `extract("re", 1, campo)` | `rex field=campo "(?<x>re)"` | `GROK` / `DISSECT` |

![Consulta KQL en Sentinel: inicios de sesión fallidos por IP](capturas/kql-consulta.svg)

---

## 25.6 Correlación, enriquecimiento y contexto

| Técnica | Ejemplo |
|---|---|
| **Correlación por umbral** | >20 fallos de inicio de sesión desde una IP en 10 minutos |
| **Correlación por secuencia** | Fallos seguidos de un éxito desde la misma IP (fuerza bruta con éxito) |
| **Correlación entre fuentes** | Alerta del EDR en WS01 + conexión del proxy desde WS01 a un dominio de reciente registro |
| **Enriquecimiento con CTI** | Comparar IPs/dominios/hashes con listas de indicadores (MISP, OpenCTI, feeds comerciales) |
| **Contexto de activos** | ¿Es un servidor crítico? ¿Un DC? ¿Quién es el propietario? (CMDB) |
| **Contexto de identidades** | ¿Es administrador? ¿Está de vacaciones? ¿Ha dejado la empresa? (RR. HH./IdP) |
| **UEBA** (*User and Entity Behavior Analytics*) | Desviaciones respecto al comportamiento habitual (horas, volumen, ubicaciones) |
| **Puntuación de riesgo** (*Risk-Based Alerting*, RBA) | En lugar de una alerta por cada evento, se suma riesgo a una entidad (usuario/equipo) y se alerta cuando supera un umbral: **menos alertas, mejor contexto** |

```kql
// Fuerza bruta con éxito: >10 fallos y después un éxito desde la misma IP para la misma cuenta
let ventana = 1h;
let fallos = SecurityEvent
  | where TimeGenerated > ago(1d) and EventID == 4625
  | summarize Fallos = count(), UltimoFallo = max(TimeGenerated) by IpAddress, TargetUserName
  | where Fallos > 10;
SecurityEvent
| where TimeGenerated > ago(1d) and EventID == 4624
| join kind=inner fallos on IpAddress, TargetUserName
| where TimeGenerated between (UltimoFallo .. (UltimoFallo + ventana))
| project TimeGenerated, IpAddress, TargetUserName, Fallos, LogonType, Computer
```

---

## 25.7 Dashboards y métricas del SIEM

Un buen panel **responde preguntas**, no decora:

| Panel | Contenido |
|---|---|
| **Salud de la ingesta** | Fuentes que **dejaron de enviar** (¡un atacante puede apagarlas!), retrasos, errores de parseo, volumen por fuente |
| **Operación del SOC** | Alertas por severidad, abiertas/cerradas, MTTD/MTTR, falsos positivos por regla |
| **Cobertura** | Técnicas ATT&CK cubiertas por reglas activas (ATT&CK Navigator) |
| **Identidad** | Fallos de autenticación, bloqueos, MFA, accesos privilegiados |
| **Perímetro** | Top de destinos bloqueados, categorías, países |

```kql
// Fuentes que no han enviado datos en las últimas 2 horas (pero sí en los últimos 7 días)
union withsource=Tabla *
| where TimeGenerated > ago(7d)
| summarize Ultimo = max(TimeGenerated) by Tabla, Computer
| where Ultimo < ago(2h)
| order by Ultimo asc
```

## 25.8 Práctica integrada

> 🧪 **Práctica 25.1 — Tres SIEM, una pregunta.** Con los datos de tu laboratorio (DC01, WS01, SRV-LNX01):
> - **Wazuh**: ya lo tienes desde el capítulo 6.
> - **Elastic**: despliega Elastic + Kibana con Docker y Elastic Agent (o Winlogbeat) en WS01.
> - **Sentinel** (prueba gratuita de 31 días con límite de ingesta) o **Splunk** (licencia gratuita de desarrollo/Free con 500 MB/día).
>
> Genera fuerza bruta contra SRV-LNX01 y DC01 desde ATK01 y responde a la misma pregunta («¿qué IPs y cuentas tuvieron más de 20 fallos y alguna tuvo éxito?») en los tres lenguajes. Compara la experiencia.

> 🧪 **Práctica 25.2 — Salud de la ingesta.** Para el agente de WS01 (o detén el servicio de Sysmon). Construye una alerta que te avise en menos de 30 minutos de que una fuente dejó de enviar.

> 🧪 **Práctica 25.3 — Entrena tu KQL y tu SPL.** Haz los retos gratuitos **KC7** (*Kusto Detective Agency* y los juegos de KC7 Cyber), y el **Boss of the SOC (BOTS)** de Splunk con sus datasets públicos.

## Resumen

- Ciclo de vida: **generación → recogida → transporte → parseo/normalización → enriquecimiento → almacenamiento → consulta → retención**. Sin NTP y sin retención suficiente no hay investigación.
- Prioriza fuentes por **casos de uso**: identidad, endpoint, nube y perímetro primero.
- Normaliza (**ECS, OCSF, ASIM, CIM, UDM**) para escribir detecciones una vez.
- Plataformas: **Splunk (SPL), Sentinel (KQL), Elastic (ES|QL/EQL), Wazuh, Google SecOps (YARA-L), QRadar (AQL)**; pipelines (Cribl…) y data lakes.
- Correlación por umbral, secuencia y fuentes; enriquecimiento; **RBA** para reducir ruido.
- Vigila la **salud de la ingesta**: una fuente silenciosa puede ser un ataque.

## Autoevaluación

1. ¿Por qué es crítico NTP para un SIEM?
2. ¿Qué tres fuentes de logs priorizarías en una empresa con Microsoft 365 y Active Directory?
3. ¿Para qué sirve un modelo de normalización como ECS u OCSF?
4. Traduce a SPL: `SecurityEvent | where EventID == 4625 | summarize count() by IpAddress`.
5. ¿Por qué en KQL es preferible `has` frente a `contains`?
6. ¿Qué es el *Risk-Based Alerting* y qué problema resuelve?
7. ¿Por qué hay que alertar cuando una fuente deja de enviar logs?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque sin relojes sincronizados no se puede ordenar ni correlacionar eventos de distintos sistemas; la línea temporal sería errónea.
2. Controladores de dominio (eventos de seguridad), Entra ID (sign-ins y audit) + Unified Audit Log de M365, y EDR de los endpoints.
3. Para que el mismo concepto tenga el mismo nombre de campo en todas las fuentes, permitiendo consultas y detecciones únicas.
4. `index=wineventlog EventCode=4625 | stats count by src_ip` (o `IpAddress` según la extracción).
5. Porque `has` busca términos completos usando el índice y es mucho más rápido; `contains` busca subcadenas y recorre más datos.
6. Asignar puntuaciones de riesgo a entidades por cada observación y alertar cuando la suma supera un umbral; reduce el volumen de alertas y aporta contexto.
7. Porque puede indicar un fallo técnico que deja un punto ciego o que un atacante ha desactivado el registro (T1562).
</details>

## Referencias

- NIST SP 800-92r1 (borrador, *Cybersecurity Log Management Planning Guide*).
- CCN-CERT, *CCN-STIC 815 Métricas e indicadores* y guías de gestión de logs del ENS.
- Microsoft Learn: *KQL quick reference*; Splunk Docs: *Search Reference*; Elastic: *ES|QL reference*, *EQL syntax*.
- OCSF: <https://schema.ocsf.io> · ECS: <https://www.elastic.co/guide/en/ecs/current/>
- KC7 Cyber: <https://kc7cyber.com> · Splunk BOTS datasets.
- Australian Signals Directorate (ACSC), *Best practices for event logging and threat detection* (2024).
