# Capítulo 28. Respuesta a incidentes y operación del SOC

**Nivel:** 🟡 Intermedio → 🔴 Experto · **Tiempo estimado:** 16 horas · **Certificaciones relacionadas:** **GCIH**, ECIH (EC-Council), CySA+, BTL1/BTL2, CCD, **GCFR** (Cloud Forensics & IR), FIRST *Incident Response* courses, CREST CRIA/CCIM

## Lo que aprenderás

- El ciclo de respuesta a incidentes según **NIST SP 800-61r3** (2025, alineado con CSF 2.0) y el clásico **PICERL** de SANS.
- **Preparación**: plan, equipo, roles, contactos, herramientas, *playbooks*, ejercicios.
- **Triaje** de alertas y clasificación de incidentes (severidad, prioridad).
- **Contención, erradicación y recuperación** con criterios para decidir.
- **Comunicación** y **notificaciones** obligatorias (RGPD, NIS2, ENS, DORA) con sus plazos.
- **Lecciones aprendidas**, métricas y mejora continua.
- Operación del **SOC**: turnos, niveles, gestión de casos, **SOAR** y automatización.
- Un caso completo: **ransomware** de principio a fin.

> 💡 **Analogía.** La respuesta a incidentes funciona como **los bomberos**. Lo más importante ocurre **antes** del fuego: formación, simulacros, hidrantes revisados, planos del edificio, números de teléfono. Cuando suena la alarma: evaluar (¿es un cubo de basura o el edificio entero?), **contener** (cerrar puertas cortafuegos), **extinguir** (erradicar), **ventilar y reconstruir** (recuperar) e **investigar la causa** para que no vuelva a pasar. Y nadie improvisa quién da las instrucciones: hay un **jefe de intervención**.

---

## 28.1 Conceptos: evento, alerta, incidente

| Término | Definición | Ejemplo |
|---|---|---|
| **Evento** | Cualquier suceso observable | Un inicio de sesión |
| **Alerta** | Evento (o combinación) que una regla considera sospechoso | 50 fallos de inicio de sesión en 5 minutos |
| **Incidente** | Suceso que **compromete** (o amenaza inminentemente) la confidencialidad, integridad o disponibilidad, o viola políticas | Una cuenta comprometida usada para acceder al correo |
| **Brecha de datos personales** (RGPD) | Incidente que afecta a datos personales | Robo de la base de datos de clientes |

### Los modelos de ciclo de vida

```mermaid
flowchart LR
    P[1 · Preparación] --> D[2 · Detección<br/>y análisis]
    D --> C[3 · Contención]
    C --> E[4 · Erradicación]
    E --> R[5 · Recuperación]
    R --> L[6 · Lecciones<br/>aprendidas]
    L --> P
    C -.-> D
    E -.-> D
```

| Fase (SANS PICERL) | NIST SP 800-61r2 (clásico) | NIST SP 800-61r3 (2025) |
|---|---|---|
| Preparación | Preparación | Funciones **Govern, Identify, Protect** del CSF 2.0 |
| Identificación | Detección y análisis | **Detect** |
| Contención | Contención, erradicación y recuperación | **Respond** |
| Erradicación | | **Respond** |
| Recuperación | | **Recover** |
| Lecciones aprendidas | Actividad post-incidente | **Identify (Improvement)**, integrada en todo el ciclo |

> 📌 **Novedad de NIST SP 800-61r3.** La revisión de 2025 deja de presentar la respuesta como un proceso aislado y la **integra en la gestión del riesgo** de toda la organización usando las funciones del CSF 2.0: la respuesta empieza en el gobierno y la preparación, y termina mejorando la protección y la detección.

---

## 28.2 Preparación: el 80 % del éxito

| Elemento | Contenido |
|---|---|
| **Plan de respuesta a incidentes** (IRP) | Alcance, definiciones, **clasificación de severidad**, roles, escalado, comunicación, obligaciones legales, aprobado por la dirección |
| **Equipo (CSIRT)** y roles | Gestor del incidente (*incident commander*), analistas, forense, comunicación, legal, RR. HH., TI, dirección, proveedor de DFIR externo (con **contrato de retención** firmado *antes*) |
| **Contactos** | Lista actualizada **fuera de los sistemas corporativos** (si el correo cae, ¿dónde está la lista?): equipo, dirección, proveedores, aseguradora de ciberriesgos, CERT nacional (**INCIBE-CERT**, **CCN-CERT**), policía/Guardia Civil, AEPD |
| **Canales de comunicación alternativos** (*out-of-band*) | Si el atacante está en tu Teams/correo, te leerá: canal alternativo (Signal, teléfonos, una herramienta de colaboración independiente) |
| **Playbooks** | Procedimientos por tipo: phishing, cuenta comprometida, malware, ransomware, BEC, fuga de datos, DDoS, insider, compromiso cloud |
| **Herramientas** | EDR, SIEM, SOAR, Velociraptor, kit forense (cap. 29), almacenamiento de evidencias, equipos limpios para el equipo de respuesta |
| **Visibilidad previa** | Logs con retención suficiente, inventario de activos, diagramas de red, cuentas privilegiadas conocidas |
| **Copias de seguridad** probadas e **inmutables** (cap. 34) | |
| **Ejercicios** | **Tabletop** (sobre el papel) con técnicos y con **dirección**; simulacros técnicos; Purple Team |
| **Ciberseguro** | Conocer sus condiciones (notificación en plazos, proveedores autorizados) |

### Clasificación de severidad (ejemplo)

| Nivel | Criterios | Ejemplo | Respuesta |
|---|---|---|---|
| **Crítico (P1)** | Impacto grave en operaciones o datos sensibles masivos; ransomware; compromiso de Tier 0 | Ransomware en servidores, Domain Admin comprometido | Activación inmediata del CSIRT y dirección, 24/7 |
| **Alto (P2)** | Compromiso confirmado limitado; riesgo de propagación | Equipo con C2 activo, cuenta comprometida con acceso a datos | Respuesta en < 1 h |
| **Medio (P3)** | Actividad maliciosa contenida o sin impacto confirmado | Malware bloqueado que llegó a ejecutarse parcialmente | Respuesta en < 4–8 h |
| **Bajo (P4)** | Intento sin éxito, violación menor de política | Phishing reportado sin clics | Siguiente día laborable |

> 💡 La **Guía Nacional de Notificación y Gestión de Ciberincidentes** (España) y la **CCN-STIC 817** definen taxonomías y niveles de peligrosidad e impacto que conviene usar como referencia, sobre todo si tienes obligaciones de notificación.

---

## 28.3 Detección y análisis: el triaje

Cuando llega una alerta, el analista N1 responde rápidamente a cinco preguntas:

| Pregunta | Cómo |
|---|---|
| **1. ¿Es real?** (verdadero o falso positivo) | Revisar la evidencia: línea de comandos, árbol de procesos, contexto del usuario/equipo, ¿hay explicación legítima (cambio aprobado, administrador conocido)? |
| **2. ¿Qué alcance tiene?** | ¿Otros equipos/usuarios con el mismo IOC/comportamiento? Buscar en SIEM/EDR |
| **3. ¿Qué impacto tiene o puede tener?** | Criticidad del activo, datos implicados, privilegios de la cuenta |
| **4. ¿Sigue activo?** | Conexiones actuales, procesos vivos, inicios de sesión recientes |
| **5. ¿Qué hago ahora?** | Cerrar (documentando), escalar a N2, contener según *playbook* |

### Plantilla de nota de triaje

```text
Alerta: [ID / título]                         Analista: [nombre]       Fecha/hora (UTC): [ ]
Entidades: usuario [ ], equipo [ ], IP [ ], hash [ ], dominio [ ]
Resumen (2–3 frases): qué pasó, cuándo, cómo se detectó.
Evidencias revisadas: [consultas, capturas, enlaces a la consola]
Valoración: Verdadero positivo / Falso positivo / Benigno esperado / Indeterminado
Justificación: [ ]
Severidad propuesta: P1–P4         ATT&CK: [ ]
Acciones realizadas: [ ]           Próximos pasos / escalado: [ ]
```

> ⚠️ **Evidencias antes de actuar.** Antes de borrar el malware o reiniciar, **preserva lo necesario** (cap. 29): memoria del equipo si es relevante, ficheros, logs, capturas de la consola. Y **anota todo con hora UTC**: la línea temporal es la columna vertebral de la investigación.

### La línea temporal del incidente

Mantén desde el minuto uno una tabla compartida:

| Hora (UTC) | Fuente | Equipo/cuenta | Evento | Fase ATT&CK | Notas |
|---|---|---|---|---|---|
| 07:12:44 | Pasarela de correo | agarcia | Recibe `Factura_0412.docm` | Acceso inicial | Remitente suplantado |
| 07:13:10 | EDR | WS01 | WINWORD → powershell -enc | Ejecución | Decodificado: descarga de 203.0.113.77 |
| 07:13:12 | Proxy | WS01 | GET http://203.0.113.77/a | C2 | |
| 07:14:02 | EDR | WS01 | Tarea `\Microsoft\OneDriveSync` | Persistencia | |
| … | | | | | |

---

## 28.4 Contención, erradicación y recuperación

### Contención: decisiones difíciles

| Estrategia | Ventajas | Inconvenientes |
|---|---|---|
| **Contención inmediata** (aislar, deshabilitar, bloquear) | Limita el daño ya | Alerta al atacante, que puede acelerar (cifrar, borrar) o cambiar de técnica; puede perderse visibilidad |
| **Observación controlada** (vigilar sin actuar) | Entender el alcance completo antes de expulsar | Riesgo de más daño; requiere madurez y aprobación de la dirección |
| **Contención coordinada** («día D») | Expulsar al atacante de **todos** los puntos a la vez (cuentas, equipos, persistencias) | Necesita conocer bien el alcance |

> 📌 **Clave.** En incidentes con **riesgo de daño inminente** (ransomware en curso, exfiltración activa), **contén primero**. En intrusiones sigilosas y extendidas (APT), expulsar al atacante de un punto mientras mantiene otros cinco solo le avisa: planifica una **expulsión coordinada**.

Acciones de contención por tipo:

| Tipo | Contención a corto plazo |
|---|---|
| Endpoint comprometido | Aislar con el EDR; bloquear IOC en toda la flota |
| Cuenta comprometida | Deshabilitar o resetear contraseña, **revocar sesiones/tokens**, revisar MFA registrados |
| Cuenta privilegiada / Tier 0 | Todo lo anterior + revisar cambios en AD/Entra, preparar el reseteo de **krbtgt** (dos veces, espaciado) |
| C2 / exfiltración | Bloquear dominios/IPs en firewall, proxy y DNS |
| Servidor web | WAF, sacar de balanceo, preservar y reconstruir |
| Ransomware | **Aislar segmentos**, cortar conexiones a copias de seguridad, desactivar cuentas comprometidas, **no apagar** sin evaluar (la memoria puede contener claves), contactar con proveedor DFIR y aseguradora |
| Nube | Desactivar claves, revocar sesiones de roles, aislar instancias (cap. 19–21) |

### Erradicación

Eliminar **todo** rastro del atacante: malware, persistencias (tareas, servicios, Run keys, WMI, cuentas, claves SSH, apps OAuth, reglas de buzón), herramientas, cuentas creadas; corregir la **causa raíz** (vulnerabilidad parcheada, configuración corregida, credenciales rotadas).

> ⚠️ **Reconstruir, no limpiar**: un equipo con compromiso profundo (rootkit, acceso de administrador prolongado) debe **reinstalarse** desde una imagen limpia. «Limpiar» es arriesgado: si se escapa una persistencia, el atacante vuelve.

### Recuperación

- Restaurar desde **copias verificadas** como limpias (anteriores al compromiso, escaneadas).
- Volver a producción **por fases**, con **monitorización reforzada** (el atacante suele intentar volver).
- Cambiar credenciales de forma ordenada (servicio, administradores, krbtgt, cuentas de servicio, secretos de aplicaciones).
- Criterios de cierre definidos: sin actividad del atacante durante X días, causa raíz corregida.

---

## 28.5 Comunicación y notificación

| Audiencia | Qué necesita |
|---|---|
| **Dirección** | Impacto en negocio, riesgos, decisiones necesarias (pagar o no un rescate es decisión de la dirección, con asesoramiento legal), próximos pasos. **Sin jerga** |
| **Empleados** | Qué hacer y qué no (no apagar equipos, no hablar con prensa), canales alternativos |
| **Clientes / afectados** | Información clara y veraz; medidas recomendadas |
| **Reguladores y autoridades** | Notificaciones obligatorias en plazo |
| **Prensa** | Portavoz único; mensajes aprobados |

### Plazos de notificación (Europa y España)

| Norma | A quién | Plazo |
|---|---|---|
| **RGPD** (art. 33 y 34) | **AEPD** (autoridad de control) | **72 horas** desde que se tiene conocimiento de la brecha de datos personales (salvo improbable riesgo); a los **afectados** sin dilación si hay alto riesgo |
| **NIS2** (y su transposición en España) | CSIRT de referencia / autoridad competente (INCIBE-CERT, CCN-CERT, ESPDEF-CERT según el caso) | **Alerta temprana en 24 h**, **notificación en 72 h** (1 mes para el informe final) para incidentes **significativos** |
| **ENS** (RD 311/2022) | **CCN-CERT** | Incidentes de peligrosidad o impacto significativo, sin demora |
| **DORA** (sector financiero) | Autoridad competente (Banco de España, CNMV, DGSFP) | Notificación inicial **en 4 h** desde la clasificación como grave (y máx. 24 h desde el conocimiento), intermedio en 72 h, final en 1 mes |
| **eIDAS 2**, **PSD2**, sectoriales | Según el caso | |
| **Denuncia** | Policía Nacional / Guardia Civil | Recomendable (obligatoria para algunos seguros); conserva evidencias |

> 📌 **Consejo.** Ten las **plantillas de notificación** preparadas y revisadas por Legal **antes** de un incidente, y una matriz de «qué norma aplica a qué tipo de incidente». En un ransomware un viernes a las 23:00 no hay tiempo de investigar qué dice la NIS2.

---

## 28.6 Lecciones aprendidas

Reunión **sin culpables** (*blameless*) en las 2 semanas siguientes al cierre:

1. ¿Qué pasó y cuándo? (línea temporal final)
2. ¿Qué funcionó bien?
3. ¿Qué falló o tardó? (detección, escalado, decisiones, herramientas, información)
4. ¿Por qué no lo detectamos antes? ¿Qué detecciones nuevas necesitamos? (cap. 26)
5. ¿Qué controles habrían evitado el incidente?
6. **Acciones** con responsable y fecha; seguimiento.

El **informe final** incluye: resumen ejecutivo, línea temporal, alcance, causa raíz, impacto, acciones de respuesta, IOC y TTP, recomendaciones.

### Métricas

| Métrica | Significado |
|---|---|
| **MTTD** (*Mean Time To Detect*) | Desde el inicio del ataque hasta su detección |
| **MTTA** (*to Acknowledge*) | Desde la alerta hasta que un analista la atiende |
| **MTTC** (*to Contain*) | Desde la detección hasta la contención |
| **MTTR** (*to Respond/Recover*) | Hasta la resolución |
| **Dwell time** | Tiempo que el atacante estuvo dentro |
| % **verdaderos positivos** por regla, volumen por analista y turno, % automatizado | Eficiencia del SOC |

---

## 28.7 Operación del SOC

![Estructura y flujo de trabajo de un SOC](img/soc-flujo.svg)

| Rol | Funciones |
|---|---|
| **Analista N1** (triaje) | Monitorizar colas, triaje, cerrar FP, escalar, acciones básicas de contención según *playbook* |
| **Analista N2** (respuesta) | Investigación profunda, contención/erradicación, coordinación con TI |
| **N3 / *threat hunter* / forense** | Hunting proactivo, forense, malware, incidentes complejos |
| **Ingeniero de detección** | Reglas, ajuste, cobertura (cap. 26) |
| **Ingeniero de SOAR/automatización** | *Playbooks* automáticos, integraciones |
| **Analista de CTI** | Inteligencia de amenazas (cap. 30) |
| **Responsable del SOC** | Métricas, personal, turnos, procesos, relación con el negocio |

### Gestión de casos

Herramientas: **TheHive** (open source) + **Cortex** (analizadores), **DFIR-IRIS** (open source), **Jira/ServiceNow SecOps**, la gestión de incidentes del propio SIEM/XDR. Cada caso registra: alertas asociadas, observables, tareas, línea temporal, evidencias, decisiones y responsables.

### SOAR y automatización

**SOAR** (*Security Orchestration, Automation and Response*) ejecuta *playbooks* automáticos: enriquecer, consultar, notificar, contener (con o sin aprobación humana).

```mermaid
flowchart TD
    A[📧 Usuario reporta phishing] --> B[Extraer IOC:<br/>remitente, URLs, adjuntos, hashes]
    B --> C[Enriquecer:<br/>reputación, sandbox, WHOIS]
    C --> D{¿Malicioso?}
    D -->|No| E[Responder al usuario:<br/>«gracias, es legítimo»<br/>cerrar]
    D -->|Sí| F[Buscar el mismo correo<br/>en todos los buzones]
    F --> G[Purgar correos<br/>bloquear remitente/URL/hash]
    G --> H{¿Alguien hizo clic<br/>o introdujo credenciales?}
    H -->|Sí| I["🔔 Crear incidente P2<br/>revocar sesiones (con aprobación N2)"]
    H -->|No| J[Cerrar con informe<br/>y agradecer al usuario]
```

Plataformas: Microsoft Sentinel (*Logic Apps* / automatización), **Splunk SOAR**, **Cortex XSOAR**, **Tines**, **Torq**, **Shuffle** (open source), **n8n** (genérico), Google SecOps SOAR, Elastic (*workflows*).

> 💡 **Qué automatizar primero:** tareas **repetitivas, frecuentes y de bajo riesgo**: enriquecimiento de alertas, análisis de phishing reportado, bloqueo de IOC confirmados, recogida de evidencias, notificaciones. Las acciones de **alto impacto** (deshabilitar un directivo, aislar un servidor de producción), con **aprobación humana** en el flujo.

---

## 28.8 Caso completo: ransomware

```mermaid
flowchart LR
    A["Día -14<br/>Credenciales VPN<br/>robadas (infostealer)"] --> B["Día -13<br/>Acceso VPN sin MFA<br/>reconocimiento AD"]
    B --> C["Día -10<br/>Kerberoasting →<br/>svc_sql (admin local<br/>en servidores)"]
    C --> D["Día -6<br/>Movimiento lateral<br/>PsExec / RDP<br/>a DC: DCSync"]
    D --> E["Día -2<br/>Exfiltración con rclone<br/>a la nube (180 GB)"]
    E --> F["Día 0 · 02:00<br/>Borrado de copias<br/>y snapshots;<br/>desactivar EDR (BYOVD)"]
    F --> G["Día 0 · 03:00<br/>Cifrado masivo<br/>vía GPO / PsExec<br/>y ESXi"]
```

| Fase | Acciones clave |
|---|---|
| **Primeros 60 minutos** | Activar el plan y el canal alternativo; **aislar** segmentos/equipos afectados (no apagar indiscriminadamente); **proteger las copias** (desconectar, comprobar inmutabilidad); deshabilitar cuentas comprometidas y la VPN si es el vector; contactar DFIR externo y aseguradora; empezar la línea temporal |
| **Primeras 24 h** | Determinar alcance (EDR, SIEM, Velociraptor), variante (nota de rescate, extensión; **ID Ransomware**, **No More Ransom** para descifradores), vector de entrada, ¿hubo **exfiltración**? (doble extorsión); notificaciones (24 h NIS2, 72 h RGPD); denuncia |
| **Decisión sobre el rescate** | **Dirección + Legal + aseguradora**. Recomendación general de autoridades: **no pagar** (no garantiza la recuperación ni evita la publicación de datos, financia el crimen y puede vulnerar sanciones internacionales) |
| **Erradicación** | Reconstruir AD si Tier 0 está comprometido (o recuperación de bosque), **reset de krbtgt ×2**, todas las contraseñas privilegiadas y de servicio, reinstalar equipos afectados, eliminar persistencias, corregir el vector (MFA en VPN, parches) |
| **Recuperación** | Prioridades del **BIA** (cap. 34): primero identidad (AD), red, sistemas críticos de negocio; restaurar desde copias limpias; monitorización reforzada |
| **Después** | Lecciones aprendidas, nuevas detecciones (Kerberoasting, rclone, borrado de VSS, BYOVD), plan de mejora |

> 🔍 **Detecciones que habrían cortado esta cadena:** inicio de VPN sin MFA desde un ASN de hosting (Día -13); 4769 con RC4 en masa (Día -10); PsExec/servicios remotos entre servidores, DCSync desde un no-DC (Día -6); `rclone.exe` o volumen saliente anómalo (Día -2); `vssadmin delete shadows`, `wbadmin delete catalog`, carga de drivers vulnerables, EDR silencioso (Día 0).

## 28.9 Práctica integrada

> 🧪 **Práctica 28.1 — Tabletop.** Organiza con compañeros (o en solitario, por escrito) un ejercicio de 90 minutos del caso de ransomware anterior con estas inyecciones: (1) el servicio de atención al cliente reporta que «no funciona nada», (2) aparece una nota de rescate, (3) un periodista llama, (4) el atacante publica una muestra de datos, (5) la aseguradora pide un informe preliminar, (6) el CEO pregunta si pagar. Para cada una, ¿quién decide, qué se hace, qué se comunica? Usa los paquetes de **CISA Tabletop Exercise Packages (CTEP)** o los escenarios de INCIBE como base.

> 🧪 **Práctica 28.2 — Incidente técnico en el laboratorio.** Con Atomic Red Team o un *script* de emulación, recrea en el laboratorio una cadena corta (phishing con macro simulada → PowerShell → tarea programada → Kerberoasting → PsExec a SRV). Después, como Blue Team: detecta, abre un caso en **TheHive** o **DFIR-IRIS**, construye la línea temporal, contén, erradica y escribe el informe final con IOC, TTP y lecciones aprendidas.

> 🧪 **Práctica 28.3 — Un playbook SOAR.** Con **Shuffle** o **n8n** (o Logic Apps en Sentinel), automatiza el *playbook* de phishing del diagrama: recibe un correo reportado, extrae URLs, consulta su reputación (VirusTotal/urlscan con tu propia clave), y crea un caso con el resultado.

## Resumen

- Ciclo: **preparación → detección/análisis → contención → erradicación → recuperación → lecciones**; NIST 800-61r3 lo integra en el CSF 2.0.
- **Preparación** es lo que más importa: plan, roles, contactos fuera de banda, *playbooks*, herramientas, retención de DFIR, ejercicios.
- **Triaje** con cinco preguntas, notas estructuradas y **línea temporal en UTC**; preservar evidencias.
- Contención inmediata vs. coordinada; **reconstruir antes que limpiar**; recuperación por fases con monitorización.
- **Notificaciones**: RGPD 72 h, NIS2 24 h/72 h, DORA 4 h, ENS al CCN-CERT; plantillas preparadas.
- SOC: niveles, gestión de casos (TheHive, IRIS), **SOAR** para lo repetitivo con aprobación humana en lo crítico.

## Autoevaluación

1. ¿Qué diferencia hay entre una alerta y un incidente?
2. ¿Por qué necesitas un canal de comunicación alternativo durante un incidente?
3. ¿Cuándo es preferible una expulsión coordinada a una contención inmediata?
4. ¿Por qué se recomienda reconstruir en lugar de limpiar un servidor comprometido?
5. ¿Cuáles son los plazos de notificación de RGPD y NIS2?
6. Nombra tres tareas idóneas para automatizar con SOAR y una que deba requerir aprobación humana.
7. ¿Qué detecciones habrían interrumpido el caso de ransomware antes del cifrado?

<details>
<summary><strong>Soluciones</strong></summary>

1. La alerta es un indicio sospechoso generado por una regla; el incidente es un compromiso real (o amenaza inminente) de la seguridad, confirmado tras el análisis.
2. Porque el atacante puede estar leyendo el correo y el chat corporativos, o estos pueden no estar disponibles (ransomware).
3. Cuando el atacante tiene múltiples puntos de acceso y persistencias, y no hay daño inminente: expulsarle de uno solo le alerta y le permite reaccionar.
4. Porque es difícil garantizar que se han eliminado todas las persistencias y modificaciones; una reinstalación desde una imagen limpia elimina esa incertidumbre.
5. RGPD: 72 h a la autoridad de control desde el conocimiento de la brecha. NIS2: alerta temprana en 24 h y notificación en 72 h (informe final en 1 mes).
6. Automatizables: enriquecimiento, análisis de phishing reportado, bloqueo de IOC confirmados, recogida de evidencias. Con aprobación: deshabilitar cuentas de directivos, aislar servidores de producción.
7. MFA/alerta en la VPN, detección de Kerberoasting (4769 RC4), PsExec/servicios remotos y DCSync, uso de rclone o volumen saliente anómalo, borrado de instantáneas y carga de drivers vulnerables.
</details>

## Referencias

- NIST SP 800-61r3, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management* (2025).
- SANS, *Incident Handler's Handbook*; FIRST, *CSIRT Services Framework*.
- CCN-CERT, *CCN-STIC 817 Gestión de ciberincidentes*; *Guía Nacional de Notificación y Gestión de Ciberincidentes*.
- INCIBE, *Gestión de incidentes* para empresas; No More Ransom: <https://www.nomoreransom.org>
- CISA, *#StopRansomware Guide* y *Tabletop Exercise Packages*.
- TheHive: <https://strangebee.com> · DFIR-IRIS: <https://dfir-iris.org> · Shuffle: <https://shuffler.io>
