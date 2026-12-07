# Capítulo 36. Carrera profesional y certificaciones

**Nivel:** 🟢 Todos los niveles · **Tiempo estimado:** 4 horas (y toda una carrera) · **Certificaciones relacionadas:** todas las del libro, ordenadas aquí

## Lo que aprenderás

- Los **roles** de la ciberseguridad defensiva, qué hace cada uno y qué necesita saber.
- El **mapa de certificaciones** por nivel y especialidad, y cuáles priorizar.
- **Rutas de aprendizaje** recomendadas (SOC, DFIR, detección, cloud, identidad, GRC, OT).
- Cómo **ganar experiencia** sin experiencia: laboratorio, portfolio, CTF, comunidad.
- **CV**, **entrevistas** técnicas y preguntas típicas.
- Marcos de competencias: **NICE** (NIST SP 800-181) y **ECSF** (ENISA).

> 💡 **Analogía.** Una carrera en ciberseguridad se parece más a **escalar una montaña con varias rutas** que a subir una escalera. Hay un **campamento base** común (sistemas, redes, fundamentos de seguridad: partes I–III de este libro) y después varias vías hacia cumbres distintas (SOC, forense, cloud, GRC…). Las certificaciones son los **refugios** del camino: demuestran que llegaste hasta ahí, pero lo que te hace subir es **caminar** (practicar).

---

## 36.1 Roles de la ciberseguridad defensiva

| Rol | Qué hace | Habilidades clave | Capítulos |
|---|---|---|---|
| **Analista SOC N1** | Triaje de alertas, primeras acciones, escalado | Sistemas, redes, logs, SIEM, phishing, curiosidad y método | 1–10, 14, 17, 25, 28 |
| **Analista SOC N2 / respondedor** | Investigación, contención, coordinación | Endpoint/EDR, AD, nube, forense básico | + 11–12, 19–21, 27–29 |
| **Ingeniero de detección** | Reglas, ajuste, cobertura ATT&CK, *detection-as-code* | KQL/SPL, Sigma, scripting, ATT&CK, emulación | 25–26, 30 |
| **Threat hunter** | Búsqueda proactiva | Datos, hipótesis, ATT&CK, CTI | 26, 30 |
| **Analista de CTI** | Inteligencia de amenazas | Análisis, redacción, OSINT, MISP/OpenCTI | 5, 30 |
| **Analista forense / DFIR** | Forense de endpoint, memoria, red, nube | Artefactos, Volatility, timelines, rigor | 29, 31 |
| **Analista de malware** | Análisis y reversing | Ensamblador, Windows internals, YARA | 31 |
| **Ingeniero de seguridad / bastionado** | Configuración segura de sistemas y redes | Linux, Windows, AD, GPO, redes | 7–13 |
| **Ingeniero de seguridad cloud** | Arquitectura y postura en AWS/Azure/GCP | IAM, red cloud, IaC, CSPM, Kubernetes | 18–22 |
| **Especialista en identidad (IAM)** | Entra ID, AD, federación, PAM, Zero Trust | Protocolos de identidad, acceso condicional | 11–12, 20, 33 |
| **DevSecOps / AppSec** | Seguridad en el desarrollo | Programación, CI/CD, SAST/SCA, contenedores | 17, 22 |
| **Seguridad de IA** | Seguridad de sistemas con LLM y agentes | LLM, *prompt injection*, arquitectura, red teaming de IA | 23–24 |
| **Gestión de vulnerabilidades** | Escaneo, priorización, seguimiento | Escáneres, CVSS/EPSS/KEV, comunicación | 32 |
| **Seguridad OT/ICS** | Infraestructuras industriales | Protocolos industriales, IEC 62443, redes | 16 |
| **Consultor / auditor GRC** | Riesgos, ISO 27001, ENS, NIS2, auditorías | Normativa, redacción, comunicación | 5, 35 |
| **Arquitecto de seguridad** | Diseño de soluciones seguras extremo a extremo | Visión amplia de todo el libro | Todo |
| **CISO / responsable de seguridad** | Estrategia, gobierno, equipo, presupuesto | Liderazgo, negocio, riesgo | 1, 28, 35 |

> 📌 **Marcos de competencias:** el **NICE Framework** (NIST SP 800-181r1) y el **European Cybersecurity Skills Framework (ECSF)** de ENISA describen 12 perfiles europeos (p. ej., *Cyber Incident Responder*, *Cyber Threat Intelligence Specialist*, *Cybersecurity Architect*, *Chief Information Security Officer*) con sus tareas y conocimientos. Úsalos para planificar tu formación o para definir puestos en tu equipo.

---

## 36.2 Mapa de certificaciones

![Mapa de certificaciones de ciberseguridad defensiva por nivel](img/ruta-certificaciones.svg)

| Nivel del libro | Fundamentos generales | SOC / Blue Team práctico | Especialidad | Gestión |
|---|---|---|---|---|
| 🟢 **Principiante** | CompTIA **ITF+**, **A+**, **ISC2 CC**, Google Cybersecurity Certificate, Microsoft **SC-900**, **AZ-900**, **AWS Cloud Practitioner** | **BTL1** (inicio), TryHackMe SOC Level 1 (certificado de ruta), LetsDefend | Cisco **CCST Cybersecurity** | — |
| 🟡 **Intermedio** | CompTIA **Network+**, **Security+**, **Linux+**, **CCNA** | **CySA+**, **BTL1**, **CCD** (CyberDefenders), **SC-200**, Splunk Core User/Power User, Elastic Certified Analyst, **Cisco CyberOps Associate** | **AZ-500**, **SC-300**, **AWS Security Specialty**, Google PCSE, **KCSA/CKA** | ISO 27001 **Foundation**, ITIL 4 |
| 🟠 **Avanzado** | **SSCP** | **GCIH**, **GCIA**, **GMON**, **BTL2**, **GCED** | **GCFA**, **GCFE**, **GCTI**, **CKS**, **GCLD/GPCS**, **GREM** (hacia experto), Splunk ES Admin | ISO 27001 **Lead Implementer/Lead Auditor**, **CRISC**, Auditor ENS, **AAISM** (IA) |
| 🔴 **Experto** | **CISSP** (5 años de experiencia o 4 con titulación), **CASP+ / SecurityX** | **GCDA**, **GNFA**, **GDAT**, **GSE** (la «cumbre» de GIAC) | **GREM**, **GCFR**, **GICSP/GRID** (OT), **OSDA** (OffSec Defense Analyst) | **CISM**, **CISA**, **CCISO**, **CGEIT** |

### Cuáles priorizar (consejo práctico)

| Situación | Recomendación |
|---|---|
| **Empiezas de cero** | ISC2 **CC** (gratuita en su versión de formación en muchas campañas) o **Security+** (muy reconocida por RR. HH., requisito en muchas ofertas); en paralelo, **práctica**: TryHackMe/LetsDefend/BTLO |
| **Quieres entrar en un SOC** | **BTL1** o **CCD** (muy prácticas) + **SC-200** si el mercado usa Microsoft (muy frecuente en España) o Splunk Power User |
| **Ya trabajas en SOC y quieres crecer** | **GCIH** (SANS SEC504) o **BTL2**; después, especialízate (GCFA, GCIA, CKS, AWS/AZ-500…) |
| **Cloud** | **AZ-500** / **SC-300** (Microsoft) o **AWS Security Specialty**; **CCSK** para la visión neutral; **CKS** para Kubernetes |
| **GRC / gestión** | **ISO 27001 Lead Implementer/Auditor**, **CISM**, y con experiencia **CISSP**; en sector público español, conocimiento profundo del **ENS** |
| **Quieres un «sello» generalista de alto nivel** | **CISSP** (requiere experiencia; puedes aprobar y ser *Associate of ISC2* mientras la acumulas) |

> 💰 **Costes orientativos** (varían; consulta siempre la web oficial): exámenes de CompTIA y Microsoft entre ~100 € (Microsoft, con descuentos para estudiantes) y ~400 € (CompTIA); ISC2 CISSP ~750 USD; certificaciones prácticas como BTL1/CCD ~400–500 USD; **GIAC** ~1.000 USD solo examen y ~8.000–9.000 USD con el curso de SANS (muchas empresas lo financian; hay becas, *Work Study* y programas como **SANS Cyber Academy**). Microsoft ofrece **descuentos y vales** en eventos (Microsoft Learn *Challenges*, *Cloud Skills*), y la renovación de sus certificaciones *Associate/Expert* es **gratuita** (evaluación en línea anual).

---

## 36.3 Rutas de aprendizaje con este libro

```mermaid
flowchart TB
    BASE["🏕️ Campamento base (todos)<br/>Partes I–II: cap. 1–12<br/>Security+ / CySA+ / BTL1"]
    BASE --> SOC["🛡️ SOC y respuesta<br/>14, 17, 25, 26, 27, 28<br/>SC-200 · GCIH · BTL2"]
    BASE --> CLOUD["☁️ Cloud<br/>18–22, 33<br/>AZ-500 · SC-300 · AWS SCS · CKS"]
    BASE --> GRC["📋 GRC<br/>5, 32, 34, 35<br/>ISO 27001 LI/LA · CISM · CISSP"]
    SOC --> DFIR["🔬 DFIR y malware<br/>29, 31<br/>GCFA · GREM"]
    SOC --> DET["🎯 Detección y hunting<br/>26, 30<br/>GCDA · GCTI"]
    BASE --> NET["🌐 Redes, telco y OT<br/>13–16<br/>GCIA · GICSP"]
    BASE --> AI["🤖 IA<br/>23–24<br/>AAISM · AIGP"]
```

| Ruta | Orden sugerido | Hitos prácticos |
|---|---|---|
| **Analista SOC (0 → 12 meses)** | Cap. 1–10 → 14 → 17 → 25 → 28 → 27 → 11–12 | Laboratorio completo; 30 retos de LetsDefend/BTLO/CyberDefenders; 5 reglas Sigma propias; Security+ y BTL1/CCD |
| **Respondedor / DFIR (12 → 36 meses)** | + 29 → 31 → 30 → 19–21 | Casos de CyberDefenders de memoria y disco; informe forense completo; GCIH → GCFA |
| **Ingeniero de detección** | + 26 → 30 → 22 | Repositorio *detection-as-code* público con CI y pruebas; Purple Team en el laboratorio |
| **Seguridad cloud** | Cap. 1–4, 7, 9 → 18–22 → 33 | Cuentas de laboratorio endurecidas; flAWS; Stratus Red Team; AZ-500/AWS SCS → CKS |
| **GRC** | Cap. 1, 5 → 35 → 34 → 32 → 28 | Mini-SGSI completo; análisis de riesgos; ISO 27001 LI → CISM |

---

## 36.4 Ganar experiencia sin experiencia

| Acción | Cómo |
|---|---|
| **Laboratorio en casa** (cap. 6) | Documenta cada práctica de este libro en un **blog** o en **GitHub**: es tu portfolio |
| **Plataformas de práctica** | **TryHackMe** (rutas SOC L1/L2), **Hack The Box** (Sherlocks: retos defensivos), **LetsDefend**, **Blue Team Labs Online**, **CyberDefenders**, **KC7**, **Splunk BOTS**, **Security Blue Team** |
| **CTF defensivos** | Ediciones de **Cyber Defenders**, **National Cyber League**, retos del **CCN-CERT** (ej. *Atenea*), **Cybercamp** de INCIBE, **European Cyber Security Challenge** (ECSC, para jóvenes) |
| **Proyectos open source** | Contribuir con reglas a **SigmaHQ**, parsers de Wazuh, *atomics* de Atomic Red Team, documentación |
| **Comunidad** | **Congresos**: RootedCON, Navaja Negra, h-c0n, EuskalHack, Mundo Hacker, las **Jornadas STIC del CCN-CERT**, ENISE (INCIBE), BSides, X1RedMasSegura; grupos locales, Discord/Telegram de la comunidad, LinkedIn |
| **Escribir** | Análisis de informes de The DFIR Report, writeups de retos (de los retirados, respetando las normas), artículos sobre lo que aprendes |
| **Puestos puente** | Soporte técnico/helpdesk, administración de sistemas o redes, NOC: dan una base excelente y muchos SOC promocionan desde ahí |
| **Programas públicos** | Formación y becas de **INCIBE**, del **CCN** (*Ángeles*), programas de talento de las comunidades autónomas, FP de **Ciberseguridad en Entornos de las Tecnologías de la Información** (curso de especialización), másteres universitarios |

> 📌 **Portfolio que impresiona en una entrevista:** (1) un repositorio con tu laboratorio como código (Vagrant/Terraform/Ansible), (2) un repositorio de detecciones Sigma con CI y pruebas, (3) tres informes de incidente/forense de retos públicos bien redactados, (4) un blog con 10 artículos técnicos claros. Eso demuestra **saber hacer**, **método** y **comunicación**: exactamente lo que buscan.

---

## 36.5 CV y entrevistas

### El CV

- **1–2 páginas**, adaptado a cada oferta (palabras clave de la descripción: SIEM, KQL, EDR, ISO 27001…).
- **Logros** concretos en lugar de tareas: «Reduje un 40 % los falsos positivos del SOC ajustando 25 reglas» mejor que «Gestión de alertas».
- Sección de **laboratorio/proyectos** con enlaces (GitHub, blog).
- Certificaciones (con fecha) y formación.
- Idiomas: el **inglés técnico** es imprescindible (documentación, herramientas, comunidad).

### Preguntas técnicas típicas (y dónde está la respuesta)

| Pregunta | Capítulo |
|---|---|
| ¿Qué ocurre desde que escribes una URL en el navegador hasta que ves la página? | 3, 4 |
| Explica el saludo TCP y la diferencia entre TCP y UDP | 3 |
| ¿Qué es la tríada CIA? Pon un ejemplo de ataque a cada dimensión | 1 |
| Cifrado simétrico vs. asimétrico; ¿qué es un hash y para qué sirve? | 4 |
| ¿Cómo funciona Kerberos? ¿Qué es el Kerberoasting y cómo lo detectas? | 11, 12 |
| ¿Qué Event IDs de Windows revisarías ante una sospecha de fuerza bruta? ¿Y de movimiento lateral? | 9, 12, Apéndice B |
| Te llega una alerta de PowerShell codificado lanzado por Word: ¿qué haces? | 27, 28 |
| ¿Cómo analizarías un correo sospechoso? | 17 |
| ¿Qué es MITRE ATT&CK y cómo lo usas? | 5, 26 |
| ¿Qué diferencia hay entre un IDS y un IPS? ¿Y entre un EDR y un antivirus? | 14, 27 |
| ¿Cómo responderías a una cuenta de Microsoft 365 comprometida? | 20, 21 |
| Escribe una consulta para encontrar inicios de sesión fallidos agrupados por IP | 25 |
| ¿Qué es el modelo de responsabilidad compartida? | 18 |
| ¿Cómo priorizarías 2.000 vulnerabilidades? | 32 |
| ¿Qué harías en la primera hora de un ataque de ransomware? | 28, 34 |

### Preguntas de comportamiento

Usa el método **STAR** (*Situación, Tarea, Acción, Resultado*): «Cuéntame una vez que cometiste un error», «una situación de presión», «cómo explicaste algo técnico a alguien no técnico», «cómo te mantienes al día». Para la última, ten una respuesta concreta: fuentes que lees (este libro te ha dado muchas), podcasts, laboratorios recientes.

> 💡 **En una entrevista técnica**, decir «no lo sé, pero lo investigaría así: …» es **mucho mejor** que inventar. Demuestra método y honestidad, dos cualidades críticas en un defensor.

---

## 36.6 Mantenerse al día (sin ahogarse)

| Tipo | Fuentes |
|---|---|
| **Avisos y alertas** | CCN-CERT, INCIBE-CERT, CISA, avisos de tus fabricantes |
| **Noticias** | BleepingComputer, The Record, The Hacker News, Dark Reading, Una al Día (Hispasec), Security Week; en español, **Segu-Info**, **CyberSecurity News** |
| **Análisis técnico** | The DFIR Report, blogs de Microsoft Security, Mandiant/Google, Unit 42, Talos, Red Canary, Elastic Security Labs, Sekoia, ESET WeLiveSecurity |
| **Podcasts** | Darknet Diaries, SANS Internet Stormcast (5 min/día), Risky Business, Defensive Security Podcast; en español: **Tierra de Hackers**, **Ciberseguridad sin censura** |
| **Newsletters** | tl;dr sec, This Week in 4n6 (forense), Detection Engineering Weekly, SANS NewsBites |
| **Redes** | LinkedIn, Mastodon/infosec.exchange, Bluesky (la comunidad infosec se ha repartido) |

> 📌 Reserva **un hueco fijo** (por ejemplo, 30 minutos cada mañana) y **aplica** lo que lees al laboratorio: leer sin practicar se olvida.

## 36.7 Ética y bienestar

- **Ética profesional**: confidencialidad, legalidad (nunca pruebes sistemas sin autorización por escrito), honestidad en los informes, respeto a la privacidad de los usuarios cuyos datos ves. Los códigos éticos de ISC2, ISACA y GIAC son exigibles a sus certificados.
- **Bienestar**: el trabajo en SOC y respuesta puede ser estresante (turnos, presión, *alert fatigue*). Cuida el descanso, pide ayuda, automatiza lo repetitivo y celebra los éxitos del equipo. Un defensor agotado comete errores.

## Resumen

- Muchos **roles** defensivos: SOC, detección, hunting, CTI, DFIR, malware, ingeniería, cloud, identidad, DevSecOps, IA, vulnerabilidades, OT, GRC, arquitectura, CISO.
- Certificaciones por nivel: **CC/Security+ → CySA+/BTL1/SC-200 → GCIH/GCFA/AZ-500/AWS SCS/CKS → CISSP/CISM/GREM/GSE**. La práctica pesa más que el título.
- **Rutas** a partir de un campamento base común (partes I–II).
- Experiencia sin experiencia: **laboratorio documentado**, plataformas, CTF, open source, comunidad, puestos puente.
- CV con logros y portfolio; entrevistas con método (STAR) y honestidad.
- Al día con un hábito fijo; ética y bienestar.

## Autoevaluación

1. ¿Qué rol se encarga de escribir y ajustar reglas de detección?
2. ¿Qué certificación es un requisito habitual de RR. HH. para puestos de entrada?
3. Propón un portfolio de cuatro elementos para un primer empleo en SOC.
4. ¿Qué es el ECSF?
5. ¿Cómo responderías a una pregunta técnica cuya respuesta no conoces?

<details>
<summary><strong>Soluciones</strong></summary>

1. El **ingeniero de detección** (*detection engineer*).
2. **CompTIA Security+** (también ISC2 CC en niveles de entrada).
3. Laboratorio como código, repositorio de detecciones Sigma con CI, informes de incidentes/forense de retos públicos y un blog técnico.
4. El *European Cybersecurity Skills Framework* de ENISA: 12 perfiles profesionales de ciberseguridad con sus misiones, tareas, habilidades y conocimientos.
5. Reconociéndolo y explicando cómo lo investigarías (fuentes, pruebas, razonamiento), en lugar de inventar.
</details>

## Referencias

- NIST SP 800-181r1 (*NICE Workforce Framework for Cybersecurity*).
- ENISA, *European Cybersecurity Skills Framework (ECSF)*.
- Paul Jerimy, *Security Certification Roadmap* (mapa visual de cientos de certificaciones).
- (ISC)², *Cybersecurity Workforce Study* (anual).
- INCIBE, *Talento en ciberseguridad*; CCN, programa *Ángeles*.
- Webs oficiales: CompTIA, ISC2, ISACA, GIAC/SANS, Microsoft Learn, AWS Training, Google Cloud, Linux Foundation, Security Blue Team, CyberDefenders, OffSec.
