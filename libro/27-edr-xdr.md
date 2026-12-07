# Capítulo 27. EDR, XDR y protección del endpoint

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 10 horas · **Certificaciones relacionadas:** **SC-200** (Defender for Endpoint), CrowdStrike Certified Falcon Responder/Hunter (CCFR/CCFH), SentinelOne certificaciones, Elastic Certified, CySA+

## Lo que aprenderás

- La evolución **antivirus → EPP → EDR → XDR → MDR**.
- Cómo funciona un EDR por dentro: sensores, telemetría, detecciones, respuesta.
- Funciones de respuesta: **aislar**, matar procesos, cuarentena, **live response**, recogida de evidencias.
- Consultas de **hunting** sobre telemetría de endpoints (Defender *Advanced Hunting*, Elastic, Velociraptor).
- Configuración y **protección del propio EDR**: anti-manipulación, exclusiones, cobertura.
- Ataques contra los EDR (**BYOVD**, *unhooking*, *EDR killers*) y cómo detectarlos.
- Alternativas abiertas: **Wazuh**, **Elastic Defend**, **Velociraptor**, **osquery**, **Sysmon**.
- Gestión de **móviles** (MDM/MTD) y macOS.

> 💡 **Analogía.** El antivirus clásico es un **portero con una lista de fotos de delincuentes**: si tu cara está en la lista, no entras; si no, pasas. El EDR es un **equipo de vigilancia con cámaras en todas las habitaciones** que graba **todo lo que hace cada persona** (qué abre, a quién llama, qué se lleva), detecta comportamientos sospechosos aunque la persona no esté en ninguna lista y permite **cerrar las puertas a distancia** (aislar el equipo) cuando algo va mal.

---

## 27.1 Evolución

| Generación | Qué hace | Limitación |
|---|---|---|
| **Antivirus (AV)** | Firmas de ficheros conocidos | No detecta lo nuevo ni lo que vive en memoria o usa herramientas legítimas |
| **EPP** (*Endpoint Protection Platform*) | AV + heurística + ML + firewall + control de dispositivos + reducción de superficie | Prevención; poca visibilidad posterior |
| **EDR** (*Endpoint Detection and Response*) | **Telemetría continua** (procesos, ficheros, red, registro, memoria), detección por **comportamiento**, **investigación** y **respuesta** remota | Solo ve el endpoint |
| **XDR** (*Extended DR*) | Correlaciona endpoint + **identidad** + **correo** + **nube** + **red** en **incidentes** unificados | Mejor dentro del ecosistema de un mismo fabricante |
| **MDR** (*Managed DR*) | **Servicio** 24/7 de un proveedor que opera la herramienta y responde | Dependencia del proveedor; definir bien qué puede hacer |
| **ITDR** (*Identity Threat DR*) | Detección y respuesta centrada en identidades (AD, Entra ID) | Complementa a EDR/XDR |

Ejemplos: **Microsoft Defender for Endpoint / Defender XDR**, **CrowdStrike Falcon**, **SentinelOne Singularity**, **Palo Alto Cortex XDR**, **Sophos Intercept X**, **Trend Vision One**, **ESET Inspect**, **Bitdefender GravityZone**, **Elastic Defend**, **Cybereason**, **WithSecure**.

> 📌 **Clave.** Las evaluaciones independientes **MITRE ATT&CK Evaluations (Enterprise)** muestran cómo cada producto detecta los pasos de un adversario emulado: úsalas para conocer **visibilidad y calidad de las detecciones**, no como un ranking (MITRE no publica ganadores).

---

## 27.2 Cómo funciona un EDR

![Arquitectura de un EDR](img/edr-arquitectura.svg)

| Componente | Función |
|---|---|
| **Sensor/agente** en el equipo | Recoge eventos del kernel (*callbacks* de procesos, hilos, imágenes, registro, ficheros, red; **ETW**, incluido *ETW Threat Intelligence*; **AMSI** para scripts; minifiltros del sistema de ficheros; en Linux **eBPF**; en macOS **Endpoint Security Framework**) |
| **Motor local** | Prevención en tiempo real (ML, firmas, comportamiento, protección anti-ransomware, protección de LSASS) |
| **Nube del fabricante** | Almacena la telemetría (normalmente 30–180 días), correlaciona, aplica analítica y **inteligencia** global |
| **Consola** | Alertas, incidentes, árbol de procesos, línea temporal, hunting, respuesta |
| **APIs** | Integración con SIEM/SOAR |

### Telemetría típica

| Evento | Ejemplo de uso |
|---|---|
| **Creación de proceso** (línea de comandos, padre, usuario, hash, firma) | Árboles de procesos sospechosos |
| **Conexiones de red** por proceso | `rundll32.exe` conectando a Internet |
| **Ficheros** creados/modificados/borrados | Cifrado masivo (ransomware), *droppers* |
| **Registro** | Persistencia |
| **Carga de módulos/DLL** | *DLL sideloading* |
| **Acceso a procesos** (`OpenProcess`) | Acceso a LSASS |
| **Scripts** (AMSI) | Contenido de PowerShell/VBScript/JScript desofuscado |
| **Inicios de sesión** | Movimiento lateral |
| **Eventos de memoria** | Inyección, *shellcode* |

---

## 27.3 Responder con un EDR

| Acción | Cuándo | Efecto |
|---|---|---|
| **Aislar el equipo** (*network containment*) | Compromiso confirmado o muy probable | Corta toda la red **excepto** la comunicación con la consola del EDR: puedes seguir investigando |
| **Matar proceso** / **cuarentena de fichero** | Malware identificado | Detiene la ejecución, guarda el fichero cifrado |
| **Bloquear hash/IOC** en toda la organización | Tras identificar un artefacto | Prevención en todos los equipos |
| **Live response** (shell remota) | Investigar y remediar | Listar procesos, recoger ficheros, ejecutar scripts aprobados |
| **Recoger paquete de investigación** | Forense | Logs, prefetch, registro, tareas, servicios, conexiones |
| **Restringir ejecución de aplicaciones** | Contención intermedia | Solo binarios firmados por Microsoft |
| **Escaneo completo** | Tras la limpieza | |
| **Revertir cambios** (algunos EDR, p. ej., *rollback* con VSS) | Ransomware | Restaurar ficheros |

```powershell
# Microsoft Defender for Endpoint: acciones por API (ejemplo con Microsoft Graph Security o la API de MDE)
# POST https://api.securitycenter.microsoft.com/api/machines/{id}/isolate
# { "Comment": "INC-0412: PowerShell malicioso desde Word", "IsolationType": "Full" }
```

> ⚠️ **Aislar tiene consecuencias**: el usuario pierde trabajo y conexión; en servidores, el servicio se detiene. Define en tus *playbooks* **quién puede aislar qué** (por ejemplo, N1 puede aislar estaciones de trabajo con alertas de severidad alta; servidores críticos requieren aprobación del responsable).

![Árbol de procesos de un incidente en la consola EDR](capturas/gui-edr-arbol-procesos.png)

---

## 27.4 Hunting en la telemetría del endpoint

### Microsoft Defender XDR — Advanced Hunting (KQL)

| Tabla | Contenido |
|---|---|
| `DeviceProcessEvents` | Creación de procesos |
| `DeviceNetworkEvents` | Conexiones |
| `DeviceFileEvents` | Ficheros |
| `DeviceRegistryEvents` | Registro |
| `DeviceImageLoadEvents` | Carga de DLL |
| `DeviceLogonEvents` | Inicios de sesión |
| `DeviceEvents` | Otros (AMSI, ASR, exploit protection, acceso a LSASS…) |
| `AlertInfo`, `AlertEvidence` | Alertas |
| `EmailEvents`, `IdentityLogonEvents`, `CloudAppEvents` | Correo, identidad y nube (XDR) |

```kql
// Procesos hijos de Office que no deberían existir
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

```kql
// LOLBins con conexiones a Internet
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe")
| where RemoteIPType == "Public"
| summarize Conexiones = count(), Destinos = make_set(RemoteUrl, 10) by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine
```

```kql
// Ficheros renombrados masivamente con extensión nueva (posible ransomware)
DeviceFileEvents
| where Timestamp > ago(1d) and ActionType == "FileRenamed"
| extend Ext = tostring(split(FileName, ".")[-1])
| summarize Ficheros = count(), Extensiones = make_set(Ext, 5) by DeviceName, InitiatingProcessFileName, bin(Timestamp, 5m)
| where Ficheros > 200
```

### Velociraptor y osquery: hunting abierto a escala

**Velociraptor** (Rapid7, open source) recoge artefactos forenses y ejecuta consultas **VQL** en miles de endpoints a la vez: ideal para **respuesta a incidentes** y *hunting* sin EDR comercial (o complementándolo). **osquery** (Linux Foundation) expone el sistema operativo como **tablas SQL**.

```sql
-- osquery: procesos escuchando en puertos y su binario
SELECT p.pid, p.name, p.path, l.port, l.address
FROM listening_ports l JOIN processes p USING (pid)
WHERE l.port NOT IN (22, 80, 443);

-- osquery: binarios en ejecución cuyo fichero ya no existe en disco (típico de malware)
SELECT pid, name, path FROM processes WHERE on_disk = 0;
```

```text
-- Velociraptor (VQL): hunt en toda la flota de tareas programadas
SELECT * FROM Artifact.Windows.System.TaskScheduler()
WHERE Command =~ "(?i)(powershell|cmd|mshta|rundll32).*(http|-enc|appdata|temp)"
```

![Velociraptor recogiendo artefactos en un endpoint](capturas/velociraptor-hunt.svg)

---

## 27.5 Configurar bien el EDR

| Aspecto | Buenas prácticas |
|---|---|
| **Cobertura** | **100 % de los equipos** (incluidos servidores, Linux, macOS, VDI); informe de equipos **sin agente** o con agente **sin comunicar** (cruza con AD, Intune, CMDB, escaneos de red). Los atacantes buscan el hueco: el servidor antiguo, el hipervisor ESXi sin agente |
| **Modo** | **Bloqueo** (no solo detección), con protección en la nube y envío de muestras |
| **Protección contra manipulación** (*tamper protection*) | **Activada**: impide desactivar el agente incluso a administradores locales |
| **Exclusiones** | **Mínimas**, específicas (ruta completa + proceso), documentadas y revisadas. Nunca `C:\Temp\*`, `*.ps1` o carpetas de usuario. Los atacantes **leen las exclusiones** y colocan su malware allí |
| **Reglas ASR** y protección de LSASS | Activadas (cap. 10) |
| **Integración** | Alertas e incidentes al SIEM/SOAR; telemetría en bruto si el presupuesto lo permite (para retención larga) |
| **Actualizaciones** | Anillos de despliegue (piloto → general), lección del **incidente de CrowdStrike (julio de 2024)**: una actualización de contenido defectuosa bloqueó ~8,5 millones de equipos Windows. Ten un plan de **recuperación masiva** (BitLocker: ¿tienes las claves accesibles si el AD también cae?) |
| **Permisos de respuesta** | RBAC en la consola: quién puede aislar, ejecutar *live response*, crear exclusiones |

```powershell
# Defender: estado de protección y exclusiones (local)
PS C:\> Get-MpComputerStatus | Select-Object AMRunningMode, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureLastUpdated
PS C:\> Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension
```

---

## 27.6 Ataques contra el EDR

| Técnica | Descripción | Detección / defensa |
|---|---|---|
| **BYOVD** (*Bring Your Own Vulnerable Driver*) | El atacante, con privilegios de administrador, carga un **driver legítimo pero vulnerable** y lo usa para matar procesos del EDR desde el kernel (herramientas como *AuKill*, *Terminator*, *EDRKillShifter*) | **Lista de bloqueo de drivers vulnerables de Microsoft** (activada por defecto en Windows 11 22H2+), **HVCI/Memory Integrity**, App Control; alerta de carga de drivers no habituales (Sysmon 6) y **servicios de tipo kernel nuevos** (7045) |
| **Desinstalar/parar el agente** | Con credenciales de administrador o el token de desinstalación | Tamper protection, contraseña/token de desinstalación protegido, **alerta de pérdida de comunicación** del sensor |
| ***Unhooking*** / *syscalls* directas | Evitar los *hooks* en modo usuario | Los EDR modernos usan telemetría de kernel/ETW-TI; detección de patrones de memoria |
| **Ataque a ETW/AMSI** (*patching*) | Parchear en memoria `EtwEventWrite` o `AmsiScanBuffer` | Detección por el propio EDR (integridad de memoria), eventos de AMSI que desaparecen |
| **Bloquear la comunicación** del EDR (reglas de WFP, *EDRSilencer*, editar `hosts`) | El agente sigue «vivo» pero no informa | Alertas de equipos **silenciosos**; detección de filtros WFP sobre los procesos del EDR |
| **Ejecutar donde no hay EDR** | Hipervisores (ESXi), dispositivos de red, equipos sin agente, VMs creadas por el atacante | **Cobertura**, monitorización de hipervisores, NDR |
| **Abusar de exclusiones** | Colocar herramientas en rutas excluidas | Exclusiones mínimas y protegidas (no visibles para usuarios locales) |

> 🔍 **Señal crítica.** Un equipo que **deja de reportar** al EDR o cuyo agente se **desinstala** sin un cambio aprobado debe tratarse como **incidente potencial**, especialmente si ocurre en varios equipos en poco tiempo: es una fase típica previa al ransomware.

---

## 27.7 Alternativas abiertas y combinaciones

| Herramienta | Papel |
|---|---|
| **Microsoft Defender Antivirus** (incluido en Windows) + **Sysmon** + **Wazuh** | Combinación gratuita sólida para pymes y laboratorios: prevención + telemetría + SIEM/XDR |
| **Elastic Defend** | EDR integrado en Elastic Security (prevención de malware, ransomware, memoria, comportamiento), con versión gratuita |
| **Velociraptor** | Recogida forense y *hunting* a escala |
| **osquery** + **Fleet** | Inventario y consultas SQL del estado de los equipos |
| **LimaCharlie**, **OpenEDR** | Plataformas con opciones gratuitas/comunitarias |
| **Falco** / **Tetragon** | Seguridad en tiempo de ejecución para Linux y contenedores (eBPF) |

## 27.8 Móviles y macOS

| Ámbito | Controles |
|---|---|
| **MDM/UEM** (Intune, Jamf, Workspace ONE, Google Endpoint Management) | Inventario, cifrado, código de bloqueo, actualizaciones, separación trabajo/personal (Android Work Profile, iOS *User Enrollment*), borrado remoto, **cumplimiento** usado por el acceso condicional |
| **MTD** (*Mobile Threat Defense*: Defender for Endpoint móvil, Lookout, Zimperium) | Detección de apps maliciosas, phishing, redes peligrosas, jailbreak/root |
| **Amenazas avanzadas** | *Spyware* mercenario (Pegasus, Predator): **actualizar**, **Modo de bloqueo** de iOS para perfiles de alto riesgo, reiniciar periódicamente, herramientas forenses como **MVT** (*Mobile Verification Toolkit*, Amnesty) |
| **macOS** | FileVault, Gatekeeper, XProtect, SIP, perfiles MDM; EDR con Endpoint Security Framework; amenazas crecientes (*infostealers* como Atomic Stealer) |

## 27.9 Práctica integrada

> 🧪 **Práctica 27.1 — Defender for Endpoint (prueba).** Si tienes un tenant de pruebas con licencias E5 o Defender for Business, incorpora WS01 y ejecuta las **simulaciones de evaluación** del portal y algunos *atomics* (cap. 26). Explora el árbol de procesos, aísla el equipo, ejecuta *live response* y recoge el paquete de investigación. Escribe tres consultas de *Advanced Hunting*.

> 🧪 **Práctica 27.2 — Velociraptor en el laboratorio.** Instala el servidor de Velociraptor en SRV-LNX01 y los clientes en WS01 y DC01. Lanza *hunts* de: tareas programadas, servicios, claves Run, conexiones de red y *Prefetch*. Ejecuta antes un par de técnicas de persistencia con Atomic Red Team y encuéntralas.

> 🧪 **Práctica 27.3 — Auditoría de exclusiones y cobertura.** Escribe un script que compare la lista de equipos del AD con la lista de equipos que reportan a tu EDR/Wazuh y genere un informe de equipos **sin protección**. Revisa las exclusiones de Defender en tus equipos y justifica o elimina cada una.

## Resumen

- **AV → EPP → EDR → XDR → MDR/ITDR**: de firmas a telemetría, comportamiento, correlación y servicio gestionado.
- Un EDR combina **sensor** (kernel, ETW, AMSI, eBPF), **motor local**, **nube** y **consola**; su telemetría es la base del *hunting*.
- Respuesta: **aislar**, matar, cuarentena, bloquear IOC, **live response**, paquetes de investigación; definir quién puede hacer qué.
- Configuración: **cobertura total**, modo bloqueo, **tamper protection**, exclusiones mínimas, anillos de actualización y plan de recuperación masiva.
- Ataques al EDR: **BYOVD**, desinstalación, silenciado, unhooking; **alerta de sensores que dejan de reportar**.
- Abiertos: Defender AV + Sysmon + Wazuh, Elastic Defend, **Velociraptor**, **osquery**.

## Autoevaluación

1. ¿Qué diferencia esencial hay entre un EPP y un EDR?
2. ¿Qué aporta un XDR respecto a un EDR?
3. ¿Qué sigue funcionando cuando aíslas un equipo con el EDR?
4. ¿Por qué las exclusiones amplias son peligrosas?
5. ¿Qué es BYOVD y qué controles lo mitigan?
6. ¿Qué lección operativa dejó el incidente de CrowdStrike de 2024?

<details>
<summary><strong>Soluciones</strong></summary>

1. El EPP se centra en **prevenir**; el EDR añade **telemetría continua**, detección por comportamiento, **investigación** y **respuesta**.
2. Correlación de señales de varias capas (endpoint, identidad, correo, nube, red) en incidentes unificados y respuesta coordinada.
3. La comunicación del equipo con la consola/nube del EDR, para seguir investigando y respondiendo.
4. Porque crean zonas ciegas donde el atacante puede colocar y ejecutar su malware sin ser analizado.
5. Cargar un driver legítimo vulnerable para obtener acceso al kernel y desactivar el EDR. Mitigan: lista de bloqueo de drivers vulnerables, HVCI, App Control, impedir privilegios de administrador y alertar de carga de drivers/servicios kernel nuevos.
6. Desplegar actualizaciones en **anillos** cuando sea posible y tener un **plan de recuperación masiva** (acceso a claves BitLocker, procedimientos, personal), porque la propia herramienta de seguridad puede causar una caída.
</details>

## Referencias

- MITRE ATT&CK Evaluations: <https://evals.mitre.org>
- Microsoft Learn: *Defender for Endpoint*, *Advanced hunting schema reference*.
- Velociraptor: <https://docs.velociraptor.app> · osquery: <https://osquery.io>
- Microsoft, *Recommended driver block rules*; LOLDrivers: <https://www.loldrivers.io>
- CISA, avisos sobre técnicas de evasión de EDR utilizadas por grupos de ransomware.
- Matt Hand, *Evading EDR* (No Starch Press, 2023): útil para entender cómo funcionan por dentro.
