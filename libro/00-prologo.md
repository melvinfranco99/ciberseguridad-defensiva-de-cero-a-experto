# Prólogo: cómo usar este libro

> *«La seguridad no es un producto, es un proceso.»* — Bruce Schneier

Bienvenido. Este libro está pensado para alguien que **parte de cero** y quiere llegar a trabajar como **profesional de ciberseguridad defensiva** (lo que en el sector se llama *Blue Team*): analista de SOC, ingeniero de detección, respondedor de incidentes, arquitecto de seguridad cloud, bastionador de sistemas, responsable de seguridad de identidades… y, si sigues hasta el final, con un nivel comparable al de las certificaciones avanzadas del sector.

No hace falta que sepas programar ni que conozcas redes. Todo se explica desde el principio, con **analogías del día a día**, **dibujos**, **diagramas**, **tablas**, **capturas** y **comandos reales** que podrás ejecutar en tu propio laboratorio.

## ¿Qué es exactamente la «ciberseguridad defensiva»?

Imagina un castillo medieval. Hay dos tipos de expertos que pueden interesarse por él:

- Los que estudian **cómo asaltarlo** (escaleras, catapultas, túneles, sobornos al guardia): el **equipo rojo** (*Red Team*, *pentesters*, hackers éticos).
- Los que se ocupan de **que nadie lo asalte**, y de que, si alguien entra, **se le detecte rápido, se le eche y se reparen los daños**: el **equipo azul** (*Blue Team*).

Este libro es para el equipo azul. Aun así, verás muchos ataques explicados: **no puedes defender lo que no entiendes**. La diferencia es el enfoque: cada vez que veamos un ataque, lo veremos desde el punto de vista de **cómo prevenirlo, cómo detectarlo y cómo responder**.

![El castillo de la defensa en profundidad](img/castillo-defensa-profundidad.svg)

## A quién va dirigido

| Perfil | Qué sacarás del libro |
|---|---|
| Persona sin experiencia técnica | Una ruta completa, ordenada y sin saltos, desde «qué es una IP» hasta investigar un incidente real. |
| Técnico de sistemas o redes | Convertir lo que ya sabes en conocimiento de seguridad: bastionado, monitorización, detección. |
| Desarrollador | Entender el lado operativo: logs, nube, identidades, DevSecOps, seguridad de IA. |
| Analista SOC junior | Profundizar en detección, *hunting*, forense, Active Directory y nube para dar el salto a senior. |
| Responsable de TI / CISO en formación | Visión completa de marcos (NIST, ISO 27001, ENS, NIS2, DORA) y de cómo se organiza una defensa madura. |

## Cómo está organizado

El libro tiene ocho partes. Cada una se apoya en las anteriores, así que la primera vez **léelo en orden**. Más adelante podrás usarlo como manual de consulta.

```mermaid
flowchart LR
    A[I. Fundamentos] --> B[II. Sistemas<br/>Linux · Windows · AD]
    A --> C[III. Redes y<br/>telecomunicaciones]
    B --> D[IV. Cloud<br/>AWS · Azure · M365 · K8s]
    C --> D
    D --> E[V. Inteligencia<br/>Artificial]
    B --> F[VI. Operaciones<br/>SOC · DFIR · Hunting]
    C --> F
    D --> F
    E --> F
    F --> G[VII. Gobierno y<br/>resiliencia]
    G --> H[VIII. Carrera y<br/>proyectos finales]
```

| Parte | Capítulos | Nivel |
|---|---|---|
| I. Fundamentos | 1–6 | 🟢 Principiante |
| II. Sistemas (Linux, Windows, Active Directory) | 7–12 | 🟢→🟡 Principiante a intermedio |
| III. Redes y telecomunicaciones | 13–17 | 🟡 Intermedio |
| IV. Cloud (AWS, Azure, Microsoft 365, GCP, Kubernetes) | 18–22 | 🟡→🟠 Intermedio a avanzado |
| V. Inteligencia artificial | 23–24 | 🟠 Avanzado |
| VI. Operaciones de seguridad (SIEM, detección, IR, forense, hunting, malware, vulnerabilidades) | 25–32 | 🟠→🔴 Avanzado a experto |
| VII. Gobierno y resiliencia | 33–35 | 🟠 Avanzado |
| VIII. Carrera y proyectos integradores | 36–37 | 🔴 Experto |
| Apéndices | A–E | Consulta |

## La escala de niveles y las certificaciones

A lo largo del libro verás este código de colores al inicio de cada capítulo. Para que tengas una referencia «del mundo real», cada nivel se compara con certificaciones conocidas del sector:

| Nivel | Qué significa | Certificaciones de referencia |
|---|---|---|
| 🟢 **Principiante** | Entiendes los conceptos y el vocabulario. Puedes seguir una conversación técnica. | CompTIA **ITF+**, **ISC2 CC** (Certified in Cybersecurity), Google Cybersecurity Certificate, Microsoft **SC-900** |
| 🟡 **Intermedio** | Sabes configurar, bastionar y monitorizar sistemas y redes. Puedes trabajar como analista SOC N1. | CompTIA **Network+**, **Security+**, **CySA+**, **BTL1** (Blue Team Level 1), **SC-200**, **AZ-500**, AWS **Security – Specialty** (inicio) |
| 🟠 **Avanzado** | Diseñas defensas, investigas incidentes, escribes detecciones, aseguras la nube. Analista N2/N3, ingeniero de detección. | **GCIH**, **GCIA**, **GMON**, **CCD** (Certified CyberDefender), **BTL2**, **AWS Security Specialty**, **SC-100**, **CKS**, **CCSP** |
| 🔴 **Experto** | Lideras la respuesta a incidentes, haces forense avanzado, *threat hunting*, arquitectura de seguridad y gobierno. | **GCFA**, **GCFE**, **GREM**, **GDAT**, **GCTI**, **GCSA**, **CISSP**, **CISM**, **OSDA** (OffSec Defense Analyst) |

> 🎓 **Certificación.** No necesitas ninguna certificación para aprender, pero son muy útiles para demostrar conocimientos y superar filtros de recursos humanos. En el capítulo 36 tienes una ruta detallada, costes aproximados, orden recomendado y cómo prepararlas con este libro.

## Convenciones del libro

Para que la lectura sea cómoda, se usan siempre los mismos recuadros:

> 💡 **Analogía.** Explicación de un concepto técnico comparándolo con algo cotidiano.

> 📌 **Clave.** Idea fundamental que debes recordar.

> ⚠️ **Cuidado.** Error típico, riesgo o confusión frecuente.

> 🧪 **Práctica.** Ejercicio para hacer en tu laboratorio.

> 🎓 **Certificación.** Relación del contenido con exámenes concretos.

> 🔍 **Detección.** Cómo se ve este ataque en los registros y cómo detectarlo.

> 🛡️ **Defensa.** Medidas concretas para prevenirlo o mitigarlo.

Los **comandos** aparecen en bloques de código. El símbolo inicial te dice dónde ejecutarlos:

```bash
$ comando        # usuario normal en Linux
# comando        # root en Linux (o con sudo)
```

```powershell
PS C:\> Get-Process     # PowerShell en Windows
```

Las **capturas de pantalla** de terminal y consolas son **recreaciones fieles** de lo que verás al ejecutar los comandos. Los nombres de equipos, usuarios, IPs y dominios son ficticios (por ejemplo, `empresa.local`, `10.10.0.0/16`, `203.0.113.0/24`, que es un rango reservado para documentación).

> ⚠️ **Cuidado — ética y legalidad.** Todo lo que se practica en este libro se hace **en tu propio laboratorio** o en sistemas para los que tengas **autorización por escrito**. Escanear, acceder o probar sistemas ajenos sin permiso es delito en prácticamente todos los países (en España, artículos 197 bis y siguientes y 264 del Código Penal). Un defensor profesional es, ante todo, alguien de confianza.

## Cómo estudiar con este libro (método recomendado)

1. **Lee** el capítulo una vez entero, sin agobiarte si algo no queda claro.
2. **Mira el vídeo** del mismo tema en la web complementaria: lo explica con otras palabras y otras imágenes.
3. **Practica**: haz todos los ejercicios 🧪 en tu laboratorio (capítulo 6). Lo que no practicas, no lo aprendes.
4. **Autoevalúate** con las preguntas del final de cada capítulo.
5. **Escribe tus propios apuntes** o, mejor aún, un blog o un repositorio en GitHub con lo que vas aprendiendo: es tu portfolio profesional.
6. **Repasa** a la semana y al mes (repetición espaciada).

```mermaid
flowchart LR
    L[📖 Leer] --> V[🎬 Ver vídeo]
    V --> P[🧪 Practicar]
    P --> A[✅ Autoevaluar]
    A --> N[📝 Documentar]
    N --> R[🔁 Repasar]
    R --> L
```

### ¿Cuánto tiempo se tarda?

Depende de tu punto de partida y del tiempo que dediques. Una estimación realista:

| Dedicación | Hasta nivel intermedio (empleable como SOC N1) | Hasta nivel avanzado | Hasta nivel experto |
|---|---|---|---|
| 5 h/semana | 9–12 meses | 2 años | 3–4 años + experiencia real |
| 10 h/semana | 5–7 meses | 12–15 meses | 2–3 años + experiencia real |
| 20 h/semana | 3–4 meses | 7–9 meses | 1,5–2 años + experiencia real |

> 📌 **Clave.** El nivel «experto» no se alcanza solo leyendo: requiere **horas de práctica y experiencia en incidentes reales**. Este libro te da todo el conocimiento y los laboratorios; la experiencia llega trabajando, participando en CTF defensivos (Blue Team Labs Online, CyberDefenders, LetsDefend, TryHackMe SOC paths) y en comunidades.

## La web complementaria

Junto con este libro tienes una **web interactiva** (carpeta `docs/` del repositorio) con:

- **Vídeos animados con voz** que explican cada parte con un enfoque distinto al del libro.
- **Animaciones interactivas**: el saludo TCP, Kerberos paso a paso, la *kill chain*, el cálculo de subredes, cómo funciona un hash…
- **Mini-laboratorios** en el navegador y **cuestionarios** de autoevaluación.
- Un **mapa de ruta** visual para seguir tu progreso.

Úsala como complemento: cuando un concepto se te atragante en el libro, míralo en la web, y viceversa.

## Índice general

**Parte I — Fundamentos**

1. [Qué es la ciberseguridad defensiva](01-ciberseguridad-defensiva.md)
2. [Cómo funciona un ordenador (visto por un defensor)](02-como-funciona-un-ordenador.md)
3. [Redes desde cero](03-redes-desde-cero.md)
4. [Criptografía práctica](04-criptografia.md)
5. [Amenazas, atacantes y marcos de referencia](05-amenazas-y-marcos.md)
6. [Tu laboratorio de prácticas](06-laboratorio.md)

**Parte II — Sistemas**

7. [Linux para defensores](07-linux-para-defensores.md)
8. [Bastionado y monitorización de Linux](08-bastionado-linux.md)
9. [Windows para defensores](09-windows-para-defensores.md)
10. [Bastionado de Windows](10-bastionado-windows.md)
11. [Active Directory: fundamentos](11-active-directory-fundamentos.md)
12. [Active Directory: ataques y defensa](12-active-directory-ataques-defensa.md)

**Parte III — Redes y telecomunicaciones**

13. [Arquitectura de red segura](13-arquitectura-red-segura.md)
14. [Monitorización de red: tcpdump, Wireshark, Zeek y Suricata](14-monitorizacion-red.md)
15. [Wi-Fi, VPN y acceso remoto](15-wifi-vpn-acceso-remoto.md)
16. [Telecomunicaciones: operadores, VoIP, móvil, BGP, DNS y OT](16-telecomunicaciones.md)
17. [Seguridad web, correo electrónico y phishing](17-web-correo-phishing.md)

**Parte IV — Cloud**

18. [Fundamentos de seguridad en la nube](18-fundamentos-cloud.md)
19. [Seguridad en AWS](19-aws.md)
20. [Seguridad en Azure y Microsoft Entra ID](20-azure-entra-id.md)
21. [Microsoft 365: SharePoint, OneDrive, Teams y Exchange Online](21-microsoft-365.md)
22. [Google Cloud, contenedores, Kubernetes y DevSecOps](22-gcp-kubernetes-devsecops.md)

**Parte V — Inteligencia artificial**

23. [Seguridad de la IA y de los LLM](23-seguridad-ia-llm.md)
24. [La IA al servicio del defensor](24-ia-para-defensores.md)

**Parte VI — Operaciones de seguridad**

25. [Logs y SIEM](25-logs-siem.md)
26. [Ingeniería de detección](26-ingenieria-deteccion.md)
27. [EDR, XDR y protección del endpoint](27-edr-xdr.md)
28. [Respuesta a incidentes](28-respuesta-incidentes.md)
29. [Análisis forense digital](29-forense-digital.md)
30. [Threat hunting e inteligencia de amenazas](30-threat-hunting-cti.md)
31. [Análisis de malware para defensores](31-analisis-malware.md)
32. [Gestión de vulnerabilidades](32-gestion-vulnerabilidades.md)

**Parte VII — Gobierno y resiliencia**

33. [Identidad, Zero Trust y acceso privilegiado](33-identidad-zero-trust-pam.md)
34. [Copias de seguridad, ransomware y continuidad](34-backup-ransomware-continuidad.md)
35. [Gobierno, riesgo y cumplimiento](35-grc-cumplimiento.md)

**Parte VIII — Carrera**

36. [Certificaciones, carrera profesional y plan de estudio](36-carrera-certificaciones.md)
37. [Proyectos integradores](37-proyectos-integradores.md)

**Apéndices**

- [A. Chuleta de comandos](A-chuleta-comandos.md)
- [B. Event IDs y fuentes de registro clave](B-event-ids.md)
- [C. Puertos y protocolos](C-puertos-protocolos.md)
- [D. Glosario](D-glosario.md)
- [E. Recursos y bibliografía](E-recursos.md)
