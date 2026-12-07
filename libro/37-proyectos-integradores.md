# Capítulo 37. Proyectos integradores: del laboratorio al mundo real

**Nivel:** 🟠 Avanzado → 🔴 Experto · **Tiempo estimado:** 40–80 horas · **Certificaciones relacionadas:** preparación práctica para **BTL2**, **GCIH**, **GCFA**, **CCD**, **SC-200**, **AZ-500**, **ISO 27001 LI**

## Lo que aprenderás

- A **combinar** todo lo aprendido en proyectos completos, como los que harás en un trabajo real.
- A producir **entregables profesionales**: arquitectura, reglas, informes, playbooks, presentaciones.
- A construir un **portfolio** que demuestre nivel experto.

> 💡 **Analogía.** Hasta ahora has aprendido a usar cada instrumento de la orquesta. Estos proyectos son los **conciertos**: tienes que tocarlos juntos, a tiempo y delante de público. Es aquí donde se nota quién sabe de verdad.

Cada proyecto incluye **objetivo**, **escenario**, **tareas**, **entregables** y una **rúbrica** de autoevaluación. Todos se hacen sobre el laboratorio del capítulo 6 (`empresa.local`) y, cuando procede, sobre cuentas cloud de prueba **propias**.

![Mapa de los proyectos integradores](img/proyectos-integradores.svg)

---

## Proyecto 1 — Construir un SOC desde cero

**Escenario.** Te contratan como primer analista de seguridad de «Empresa, S. L.» (80 empleados, Microsoft 365, un AD local, una web en Linux y una pequeña cuenta AWS). No hay nada de monitorización.

| # | Tarea | Capítulos |
|---|---|---|
| 1 | Inventario de activos y fuentes de log; prioriza por riesgo | 5, 25, 32 |
| 2 | Despliega **Wazuh** (SIEM/XDR) con agentes en DC01, WS01, SRV-LNX01; **Sysmon** en Windows; **auditd** en Linux | 8, 9, 25 |
| 3 | Integra los registros de M365/Entra (o simúlalos) y **CloudTrail** | 19–21 |
| 4 | Instala **Suricata + Zeek** en un puerto espejo del FW01 | 14 |
| 5 | Implanta **15 detecciones** priorizadas (mapeadas a ATT&CK) | 26 |
| 6 | Escribe **5 playbooks** (phishing, cuenta comprometida, malware en endpoint, ransomware, fuga de datos) | 28 |
| 7 | Crea un **cuadro de mando** para la dirección con 6 KPI | 28, 35 |

**Entregables:** diagrama de arquitectura del SOC; tabla de fuentes de log con retención; repositorio de detecciones; playbooks; panel; informe ejecutivo de 2 páginas.

| Rúbrica | Básico | Competente | Experto |
|---|---|---|---|
| Visibilidad | Logs de Windows | + Linux, red y nube | + Cobertura ATT&CK medida y huecos priorizados |
| Detecciones | Reglas por defecto | 15 reglas propias probadas | *Detection-as-code* con CI, pruebas con Atomic Red Team y métricas de ruido |
| Respuesta | Pasos genéricos | Playbooks por escenario | Playbooks con automatización SOAR (Shuffle/n8n) y criterios de escalado |

---

## Proyecto 2 — Bastionado integral y auditoría

**Escenario.** La auditoría de ENS (categoría MEDIA) es en tres meses. Debes bastionar y demostrarlo con evidencias.

| # | Tarea | Capítulos |
|---|---|---|
| 1 | Línea base **CIS** para Windows 11, Server 2022/2025 y Ubuntu; aplicar con **GPO** y **Ansible** | 7–10 |
| 2 | **Tiering** de AD, LAPS, gMSA, Protected Users, desactivar NTLMv1/SMBv1, firmas LDAP/SMB | 11–12 |
| 3 | Auditoría con **PingCastle**, **Purple Knight** y **BloodHound CE**; corrige los 10 hallazgos principales | 12 |
| 4 | Medición antes/después con **CIS-CAT Lite**, **Lynis**, **HardeningKitty** | 8, 10 |
| 5 | Segmentación con el FW01 (VLAN de usuarios, servidores, gestión) | 13 |
| 6 | Mapa de medidas del ENS ↔ evidencias | 35 |

**Entregables:** informe de bastionado con puntuaciones antes/después; GPO exportadas y *playbooks* de Ansible en Git; matriz de cumplimiento con evidencias.

---

## Proyecto 3 — Purple Team: emular un grupo de ransomware

**Escenario.** La dirección quiere saber si detectaríais un ataque como los de los informes de The DFIR Report.

| Fase | Emulación (en el laboratorio, ATK01 → objetivos propios) | Lo que debes comprobar |
|---|---|---|
| Acceso inicial | Documento con macro o LNK de prueba (Atomic T1566/T1204) | Alerta de correo/EDR, árbol de procesos |
| Ejecución | PowerShell codificado (`-enc`) que descarga desde 203.0.113.77 (simulado) | Sysmon 1/3, 4104, regla Sigma |
| Persistencia | Tarea programada, clave Run | 4698, Sysmon 13 |
| Credenciales | Volcado de LSASS (Atomic T1003.001), Kerberoasting | Sysmon 10, 4769 RC4 |
| Movimiento lateral | PsExec/WMI hacia SRV | 7045, 4624 tipo 3, Zeek SMB |
| Descubrimiento | `AdFind`, `net group "domain admins"` | Detección de enumeración |
| Exfiltración | rclone a un bucket MinIO del laboratorio | Proxy/DNS, volumen |
| Impacto | `vssadmin delete shadows`, cifrado simulado de una carpeta de prueba | Alertas de inhibición de recuperación |

Usa **Atomic Red Team**, **MITRE Caldera** y el plan de emulación de **CTID** (*Center for Threat-Informed Defense*) como referencia.

**Entregables:** matriz de resultados (técnica → ¿registrado? ¿alertado? ¿tiempo?), capa de **ATT&CK Navigator** antes/después, nuevas reglas, informe con recomendaciones priorizadas.

---

## Proyecto 4 — Respuesta a incidentes y forense completo (INC-0412)

**Escenario.** Retoma el incidente **INC-0412** que ha recorrido el libro: el 14 de marzo a las 09:12, **agarcia** abrió un adjunto que ejecutó PowerShell codificado; se cargó `upd.dll` y hubo conexiones al C2 `update-cdn-check.com`.

| # | Tarea | Capítulos |
|---|---|---|
| 1 | Triaje y **contención** (aislamiento por EDR, bloqueo de IOC, reseteo de credenciales, revocación de sesiones) | 27, 28 |
| 2 | Adquisición: **memoria** (WinPmem), **triaje** (KAPE/Velociraptor), imagen de disco; cadena de custodia | 29 |
| 3 | Análisis de memoria con **Volatility 3** (malfind, netscan, pstree) | 29 |
| 4 | **Línea temporal** con Plaso/Timeline Explorer; artefactos (Prefetch, Amcache, ShimCache, MFT, EVTX) | 29 |
| 5 | Análisis estático de `upd.dll` (capa, strings, YARA) | 31 |
| 6 | **Hunting** de los IOC y TTP en toda la flota | 30 |
| 7 | Erradicación, recuperación, lecciones aprendidas | 28 |
| 8 | Notificaciones: ¿aplica NIS2/RGPD? Borrador de comunicación | 28, 35 |

**Entregables:** informe técnico (resumen ejecutivo, cronología, alcance, causa raíz, IOC, TTP ATT&CK, acciones, recomendaciones); regla YARA y Sigma; presentación de 10 minutos para la dirección.

> 📌 **Plantilla de cronología** (fragmento):
>
> | Hora (UTC) | Host | Evento | Fuente | ATT&CK |
> |---|---|---|---|---|
> | 08:12:31 | WS01 | `WINWORD.EXE` lanza `powershell.exe -enc …` | Sysmon 1 | T1204.002, T1059.001 |
> | 08:12:34 | WS01 | Conexión a 203.0.113.77:80 | Sysmon 3, Zeek | T1105 |
> | 08:13:02 | WS01 | `rundll32.exe upd.dll,Start` | Sysmon 1 | T1218.011 |
> | 08:13:05 | WS01 | DNS `update-cdn-check.com` | Sysmon 22 | T1071.004 |

---

## Proyecto 5 — Seguridad cloud de extremo a extremo

**Escenario.** La empresa migra la web y datos de clientes a AWS y Azure, y usa M365 con SharePoint.

| # | Tarea | Capítulos |
|---|---|---|
| 1 | *Landing zone* con organización/management groups, SCP/Azure Policy, CloudTrail organizativo, GuardDuty/Defender for Cloud | 18–20 |
| 2 | IAM con mínimo privilegio, **federación** desde Entra ID, sin claves de larga duración (OIDC en CI/CD) | 19, 20, 22, 33 |
| 3 | **Acceso condicional**: MFA resistente a phishing para administradores, bloqueo de autenticación heredada, dispositivos conformes | 20, 33 |
| 4 | **IaC** con Terraform escaneada por Checkov/Trivy en el pipeline | 22 |
| 5 | Revisión de **compartición en SharePoint/OneDrive**, etiquetas y DLP | 21 |
| 6 | **Prowler/ScoutSuite** antes y después | 19, 20 |
| 7 | Simulaciones con **Stratus Red Team** y verificación de detecciones | 19, 26 |

**Entregables:** diagrama de arquitectura, código Terraform, informe de postura antes/después, consultas de detección (KQL/CloudTrail Lake o Athena).

---

## Proyecto 6 — IA segura y IA para el SOC

**Escenario.** La empresa despliega un asistente interno con RAG sobre SharePoint y quiere usar IA en el SOC.

| # | Tarea | Capítulos |
|---|---|---|
| 1 | **Modelo de amenazas** del asistente (OWASP LLM Top 10, tríada letal) | 23 |
| 2 | Pruebas de *prompt injection* directa e indirecta con **garak/PyRIT/promptfoo** | 23 |
| 3 | Controles: permisos heredados, filtrado, *human-in-the-loop*, registros, límites de herramientas | 23 |
| 4 | Asistente de triaje de alertas con la API de Claude (cap. 24) que **no** ejecuta acciones, solo sugiere; evalúa calidad con 50 alertas etiquetadas | 24 |
| 5 | Política de uso de IA y registro en el inventario de riesgos (AI Act, ISO 42001) | 23, 35 |

**Entregables:** modelo de amenazas, informe de pruebas, código del asistente con evaluación, política.

---

## Proyecto 7 — Programa de seguridad para la dirección

**Escenario.** Te nombran responsable de seguridad. Debes presentar un plan a 2 años.

| # | Tarea |
|---|---|
| 1 | Evaluación de madurez con **NIST CSF 2.0** (perfil actual y objetivo) |
| 2 | Análisis de riesgos (10 riesgos principales) y cuantificación de 2 con **FAIR** |
| 3 | Hoja de ruta por trimestres con coste y reducción de riesgo esperada |
| 4 | Mapa de cumplimiento (NIS2, ENS o ISO 27001 según el sector) |
| 5 | Ejercicio **tabletop** de ransomware con la dirección (guion, *injects*, lecciones) |
| 6 | Presentación de 15 minutos |

**Entregables:** documento de estrategia, registro de riesgos, hoja de ruta, guion de tabletop, presentación.

---

## Cómo presentar tus proyectos (portfolio)

| Elemento | Consejo |
|---|---|
| **Repositorio por proyecto** | README con objetivo, arquitectura (diagrama), cómo reproducirlo, resultados y lecciones |
| **Informes** en PDF | Redacción profesional, resumen ejecutivo al principio |
| **Capturas y vídeos cortos** | Una demo de 3 minutos vale más que 30 páginas |
| **Anonimiza** | Nunca publiques datos reales de empleadores o clientes |
| **Honestidad** | Indica qué es laboratorio y qué limitaciones tiene |

## Cierre del libro

Si has llegado hasta aquí practicando, ya no eres la persona que abrió el capítulo 1. Sabes cómo funcionan los sistemas, las redes, la identidad y la nube; cómo los atacan; cómo **detectarlos**, **responder** y **recuperarse**; y cómo **gobernar** la seguridad de una organización.

La ciberseguridad defensiva no se termina nunca: las amenazas cambian, la tecnología cambia, y tú también. Mantén el laboratorio vivo, sigue aprendiendo cada semana, comparte lo que sabes y recuerda que detrás de cada alerta hay personas a las que estás protegiendo.

> 🛡️ **Los defensores tienen que acertar siempre, se dice.** No es verdad: los atacantes también tienen que acertar en **cada paso** de su cadena, y tú solo necesitas **detectarlos en uno**. Esa es la ventaja del defensor. Úsala.

## Referencias

- The DFIR Report: <https://thedfirreport.com/> (escenarios reales para los proyectos 3 y 4).
- MITRE CTID, *Adversary Emulation Library*: <https://github.com/center-for-threat-informed-defense/adversary_emulation_library>
- Atomic Red Team: <https://github.com/redcanaryco/atomic-red-team>; MITRE Caldera.
- CISA, *Tabletop Exercise Packages* (CTEP).
- NIST CSF 2.0 *Quick Start Guides*.
