# Capítulo 32. Gestión de vulnerabilidades y exposición

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 10 horas · **Certificaciones relacionadas:** CySA+ (dominio de gestión de vulnerabilidades), Tenable/Qualys/Rapid7 certificaciones de producto, GEVA (SANS *Enterprise Vulnerability Assessor*), CompTIA PenTest+ (perspectiva complementaria)

## Lo que aprenderás

- El **ciclo de vida** de la gestión de vulnerabilidades y su evolución a **CTEM** (*Continuous Threat Exposure Management*).
- **CVE, CWE, CPE, CVSS v4.0**, **EPSS**, **CISA KEV** y **SSVC**: cómo **priorizar** de verdad.
- **Escáneres**: autenticados vs. no autenticados, agentes, escaneo externo; OpenVAS, Nessus, Qualys, Rapid7, Defender Vulnerability Management.
- **Superficie de ataque externa** (EASM) y escaneo continuo.
- **Gestión de parches**: anillos, SLA, excepciones, compensación.
- Métricas e informes para la dirección.
- Pentest, Red Team y *bug bounty* desde la óptica del defensor.

> 💡 **Analogía.** Gestionar vulnerabilidades es como **mantener un edificio antiguo**: siempre habrá grietas, goteras y cerraduras viejas. No puedes arreglarlo todo a la vez, así que priorizas: primero **la puerta principal que no cierra y que los ladrones del barrio ya están probando** (vulnerabilidad expuesta, explotada activamente), después las ventanas del primer piso, y la grieta estética del ático puede esperar. El error típico es arreglar por orden de lista en lugar de por **riesgo real**.

---

## 32.1 El ciclo de vida

```mermaid
flowchart LR
    A[1 · Inventario<br/>de activos] --> B[2 · Descubrir<br/>escanear, agentes,<br/>SBOM, EASM]
    B --> C[3 · Priorizar<br/>CVSS + EPSS + KEV<br/>+ criticidad + exposición]
    C --> D[4 · Remediar<br/>parchear, configurar,<br/>mitigar, aceptar]
    D --> E[5 · Verificar<br/>re-escanear]
    E --> F[6 · Informar<br/>métricas, SLA,<br/>tendencias]
    F --> A
```

> 📌 **Clave.** Sin **inventario de activos** (cap. 1: CIS Control 1 y 2) no hay gestión de vulnerabilidades: no puedes proteger lo que no sabes que tienes. Los atacantes encuentran a menudo **el servidor olvidado** antes que tú.

### De la gestión de vulnerabilidades a CTEM

Gartner propuso **CTEM** (2022) como programa continuo de **gestión de la exposición** en cinco etapas: **alcance** (qué importa al negocio), **descubrimiento** (activos, vulnerabilidades, malas configuraciones, identidades expuestas), **priorización** (explotabilidad y rutas de ataque), **validación** (¿es realmente explotable? BAS, pentest, rutas de ataque) y **movilización** (que los equipos responsables lo arreglen). La diferencia: no solo CVE, sino **toda la exposición** (configuraciones, identidades, SaaS, nube) y validada.

---

## 32.2 El vocabulario

| Término | Significado | Ejemplo |
|---|---|---|
| **CVE** | Identificador único de una vulnerabilidad pública (MITRE, con **CNA** que los asignan) | CVE-2021-44228 (Log4Shell) |
| **NVD** | Base de datos del NIST que enriquece los CVE (CVSS, CPE, CWE) | |
| **EUVD** | Base de datos europea de vulnerabilidades de **ENISA** (operativa desde 2025, prevista en NIS2) | |
| **CWE** | Tipo de debilidad | CWE-79 (XSS), CWE-89 (SQLi), CWE-787 (escritura fuera de límites) |
| **CPE** | Nombre estandarizado de producto/versión | `cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*` |
| **CVSS** | Puntuación de **gravedad técnica** (0–10) | 10.0 Crítica |
| **EPSS** | **Probabilidad** (0–1) de que se explote en los próximos 30 días, calculada por FIRST con datos reales | 0,97 = muy probable |
| **CISA KEV** | Catálogo de vulnerabilidades **explotadas activamente** (*Known Exploited Vulnerabilities*) | ~1.400+ entradas |
| **SSVC** | Árbol de decisión (CISA/CERT-CC) para decidir *Track / Track\* / Attend / Act* | |
| **Zero-day** | Vulnerabilidad explotada antes de que exista parche | |
| **N-day** | Vulnerabilidad conocida con parche disponible (la mayoría de los ataques) | |

### CVSS v4.0

**CVSS v4.0** (FIRST, noviembre de 2023) sustituye progresivamente a v3.1. Grupos de métricas:

| Grupo | Métricas (resumen) | Quién lo rellena |
|---|---|---|
| **Base** (CVSS-B) | Vector de ataque (Red/Adyacente/Local/Físico), complejidad, **requisitos de ataque** (nuevo), privilegios, interacción del usuario (Ninguna/Pasiva/Activa), impacto CIA en el **sistema vulnerable** y en **sistemas subsiguientes** | Fabricante / NVD |
| **Threat** (CVSS-BT) | Madurez del exploit (*Attacked / POC / Unreported*) | Tú (o con inteligencia) |
| **Environmental** (CVSS-BE / BTE) | Requisitos de seguridad (CIA) del activo en **tu** entorno, métricas modificadas | Tú |
| **Supplemental** | Automatable, Recovery, Safety, Value Density… (informativas, no alteran la puntuación) | |

| Puntuación | Severidad |
|---|---|
| 0.0 | Ninguna |
| 0.1–3.9 | Baja |
| 4.0–6.9 | Media |
| 7.0–8.9 | Alta |
| 9.0–10.0 | Crítica |

> ⚠️ **CVSS mide gravedad, no riesgo.** Más de la mitad de las vulnerabilidades publicadas tienen CVSS alto o crítico, pero solo un pequeño porcentaje se explota alguna vez. Si priorizas solo por CVSS, tu equipo intentará parchear miles de «críticas» y se perderá las pocas que importan.

---

## 32.3 Priorizar por riesgo

![Matriz de priorización de vulnerabilidades](img/priorizacion-vulns.svg)

Combina **cuatro preguntas**:

1. **¿Se está explotando?** → **CISA KEV**, inteligencia, alertas del CCN-CERT/INCIBE, **EPSS** alto.
2. **¿Está expuesto?** → ¿Accesible desde Internet? ¿Desde la red de usuarios? ¿Requiere autenticación?
3. **¿Qué importancia tiene el activo?** → Tier 0, datos sensibles, sistema crítico de negocio.
4. **¿Hay controles compensatorios?** → WAF con regla virtual, segmentación, EDR, servicio desactivado.

| Prioridad | Criterio (ejemplo de política) | SLA orientativo |
|---|---|---|
| **P0 – Emergencia** | En **KEV** o explotada activamente **y** expuesta a Internet / activo Tier 0 | **24–72 h** (o mitigación inmediata) |
| **P1 – Crítica** | KEV o EPSS ≥ 0,5 en activos internos; o CVSS ≥ 9 expuesto | 7 días |
| **P2 – Alta** | CVSS ≥ 7 en activos importantes, EPSS moderado | 30 días |
| **P3 – Media** | Resto de altas y medias | 90 días |
| **P4 – Baja** | Bajas, informativas | Ciclo normal / aceptar |

> 📌 La **Directiva Operativa Vinculante BOD 22-01** de CISA obliga a las agencias federales de EE. UU. a corregir las vulnerabilidades del KEV en plazos (normalmente 2–3 semanas). Es una **buena referencia** para cualquier organización: **el catálogo KEV es la lista de lo que, con seguridad, se está usando**.

```bash
# ¿Está este CVE en el KEV de CISA? ¿Cuál es su EPSS?
$ curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
    | jq '.vulnerabilities[] | select(.cveID=="CVE-2024-3400") | {cveID, vendorProject, product, dateAdded, dueDate, knownRansomwareCampaignUse}'
$ curl -s "https://api.first.org/data/v1/epss?cve=CVE-2024-3400" | jq '.data[0] | {cve, epss, percentile}'
```

![Consultando KEV y EPSS para priorizar](capturas/kev-epss.svg)

---

## 32.4 Descubrir: escáneres y fuentes

| Método | Ventajas | Limitaciones |
|---|---|---|
| **Escaneo de red no autenticado** | Ve lo que ve un atacante desde la red | Muchos falsos positivos/negativos; no ve software local |
| **Escaneo autenticado** (credenciales SSH/WinRM/SMB) | **Mucho más preciso**: versiones instaladas, parches, configuración | Gestionar credenciales del escáner con mínimo privilegio y cuidado (son un objetivo) |
| **Agentes** | Portátiles fuera de la oficina, sin credenciales de red, continuo | Despliegue y mantenimiento |
| **EDR / gestión de vulnerabilidades integrada** (Defender Vulnerability Management, CrowdStrike Spotlight…) | Sin agente adicional, inventario de software en tiempo real | Cobertura limitada a donde hay EDR |
| **Escaneo de imágenes, contenedores y SBOM** | DevSecOps (cap. 22) | |
| **CSPM** | Malas configuraciones en la nube | |
| **EASM** (*External Attack Surface Management*) | Descubre **activos expuestos que no conocías** (subdominios, IPs, certificados, buckets) | |
| **Pentest / Red Team / bug bounty** | Valida la explotabilidad real y encadena fallos | Puntual (salvo bug bounty) |

| Herramienta | Tipo |
|---|---|
| **Greenbone / OpenVAS** | Open source |
| **Tenable Nessus / Tenable.io / Tenable One** | Comercial (Nessus Essentials gratuito hasta 16 IPs) |
| **Qualys VMDR**, **Rapid7 InsightVM** | Comerciales |
| **Microsoft Defender Vulnerability Management** | Integrado en Defender for Endpoint |
| **Nuclei** (ProjectDiscovery) | Plantillas comunitarias para comprobar vulnerabilidades concretas (web, red, nube); muy rápido para «¿estoy afectado por el CVE de hoy?» |
| **Trivy**, **Grype** | Contenedores, SBOM, IaC |
| **Wazuh** (módulo de vulnerabilidades) | Inventario de paquetes vs. bases de CVE |

```bash
# OpenVAS/Greenbone con contenedores oficiales (laboratorio)
$ docker compose -f docker-compose.yml -p greenbone-community-edition up -d
# Comprobar rápidamente una exposición concreta con Nuclei (solo sobre tus activos autorizados)
$ nuclei -u https://srv-web.empresa.local -tags cve,kev -severity critical,high
# Nmap: detección de versiones y scripts de vulnerabilidades (autorizado)
$ nmap -sV --script vulners -p 22,80,443,445,3389 10.10.0.0/24
```

> ⚠️ **Escanea solo lo que tienes autorización para escanear.** Coordina con los responsables (un escaneo puede tumbar sistemas frágiles, especialmente OT e impresoras), define ventanas y avisa al SOC para que no lo trate como un ataque (o mejor: que **sí** lo detecte y lo documente como prueba).

---

## 32.5 Remediar

| Opción | Cuándo |
|---|---|
| **Parchear / actualizar** | Lo normal |
| **Cambiar la configuración** | Desactivar el protocolo/servicio vulnerable (SMBv1, TLS 1.0, módulo innecesario) |
| **Mitigar / compensar** | No hay parche o no se puede aplicar aún: **WAF con *virtual patching***, aislar, restringir acceso, desactivar funcionalidad, reglas IPS, monitorización reforzada |
| **Aceptar el riesgo** | Formalmente, con **responsable del negocio**, justificación, controles compensatorios y **fecha de revisión** |
| **Retirar el activo** | Sistemas sin soporte (EOL) que no pueden protegerse |

### Gestión de parches

| Buenas prácticas | Detalle |
|---|---|
| **Anillos de despliegue** | Piloto (TI) → primera ola (10 %) → general → críticos; con criterios de avance |
| **Automatizar** | WSUS/**Intune** (Windows Update for Business, *Autopatch*), **SCCM/ConfigMgr**, Ansible, `unattended-upgrades`/`dnf-automatic`, gestores de terceros para software no Microsoft (navegadores, Java, Adobe, 7-Zip…) |
| **Prioridad al perímetro** | VPN, firewalls, gateways, servidores de correo, aplicaciones web expuestas: **horas, no semanas** |
| **Firmware y dispositivos** | BIOS/UEFI, BMC (iLO/iDRAC), switches, impresoras, IoT: a menudo olvidados |
| **Ventanas de mantenimiento** acordadas con el negocio | |
| **Excepciones** documentadas y con caducidad | |
| **Verificación** | Re-escaneo tras parchear; no basta con «se lanzó el despliegue» |
| **Martes de parches** | Microsoft publica el **segundo martes** de cada mes; muchos fabricantes se alinean. Sigue los avisos fuera de ciclo |

---

## 32.6 Métricas e informes

| Métrica | Para qué |
|---|---|
| **Cumplimiento de SLA** por prioridad (% remediadas en plazo) | La métrica principal |
| **MTTR** de vulnerabilidades por prioridad | Velocidad |
| **Vulnerabilidades KEV abiertas** (número y antigüedad) | Exposición real; debería tender a **cero** |
| **Cobertura** de escaneo (% de activos escaneados autenticadamente en los últimos 30 días) | Puntos ciegos |
| **Activos EOL** | Riesgo estructural |
| **Tendencia** de exposición (no solo recuento bruto) | Para la dirección |
| **Excepciones** activas y caducadas | Gobierno |

> 💡 **Para la dirección**, menos números y más riesgo: «Tenemos 3 vulnerabilidades explotadas activamente en sistemas expuestos a Internet; 2 se corregirán esta semana; la tercera requiere sustituir un equipo sin soporte: necesitamos aprobar 15.000 €».

---

## 32.7 Pruebas ofensivas desde la óptica del defensor

| Ejercicio | Objetivo | Qué aporta al Blue Team |
|---|---|---|
| **Escaneo de vulnerabilidades** | Encontrar fallos conocidos | Lista para remediar |
| **Pentest** | Explotar y encadenar fallos en un alcance definido | Validación real, rutas de ataque |
| **Red Team** | Emular a un adversario con un objetivo (p. ej., acceder a la nómina), sigilosamente | **Prueba la detección y respuesta**, no solo la prevención |
| **Purple Team** | Colaborativo, técnica a técnica (cap. 26) | Mejora directa de detecciones |
| **Bug bounty / divulgación coordinada (VDP)** | Investigadores externos reportan fallos | Descubrimiento continuo; publica un `security.txt` (RFC 9116) y una política de divulgación |
| **TIBER-EU / TLPT** (DORA) | Red Team basado en inteligencia para entidades financieras críticas | Obligatorio para algunas entidades bajo DORA |

## 32.8 Práctica integrada

> 🧪 **Práctica 32.1 — Programa en miniatura.** En el laboratorio:
> 1. Inventaria los activos (nmap + lista manual) en una hoja con criticidad y exposición.
> 2. Escanea con **Greenbone/OpenVAS** en modo autenticado (crea una cuenta de escaneo con mínimo privilegio en Windows y Linux).
> 3. Exporta los resultados y enriquécelos con **EPSS** y **KEV** con un script (Python o PowerShell).
> 4. Prioriza según la tabla 32.3, «parchea» lo P0/P1 y verifica con un re-escaneo.
> 5. Elabora un informe de una página para «dirección».

> 🧪 **Práctica 32.2 — Superficie externa.** Para un dominio propio (o de un programa de bug bounty con alcance público, respetando sus reglas): descubre subdominios (`subfinder`, crt.sh), servicios (`httpx`, `naabu` o `nmap`) y tecnologías; identifica qué expondría a un atacante y qué deberías retirar.

## Resumen

- Ciclo: **inventario → descubrir → priorizar → remediar → verificar → informar**; evolución a **CTEM**.
- Vocabulario: **CVE, CWE, CPE, CVSS v4.0, EPSS, KEV, SSVC**, EUVD.
- **Prioriza por riesgo**: ¿explotada (KEV/EPSS)? ¿expuesta? ¿activo crítico? ¿controles compensatorios? SLA por prioridad.
- Descubrimiento: escaneo **autenticado**, agentes, EDR, contenedores, CSPM, **EASM**, Nuclei para comprobaciones rápidas.
- Remediar: parchear, configurar, mitigar (*virtual patching*), aceptar formalmente, retirar EOL; parches por **anillos**, perímetro en horas.
- Métricas: SLA, MTTR, **KEV abiertas**, cobertura, EOL.

## Autoevaluación

1. ¿Por qué el inventario de activos es el primer paso?
2. ¿Qué diferencia hay entre CVSS y EPSS?
3. ¿Qué es el catálogo KEV y por qué es tan útil?
4. ¿Por qué el escaneo autenticado es preferible?
5. ¿Qué harías con una vulnerabilidad crítica explotada en un dispositivo que no tiene parche?
6. ¿Qué métrica de vulnerabilidades presentarías a la dirección y por qué?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque no se pueden escanear, priorizar ni proteger activos que no se conocen; los olvidados son los más vulnerables.
2. CVSS mide la **gravedad técnica** de la vulnerabilidad; EPSS estima la **probabilidad de explotación** en los próximos 30 días.
3. La lista de vulnerabilidades con explotación activa confirmada; permite centrar el esfuerzo en lo que los atacantes usan realmente.
4. Porque obtiene versiones y parches instalados con precisión, reduciendo falsos positivos y negativos.
5. Mitigar: restringir o cortar la exposición, *virtual patching* (WAF/IPS), desactivar la funcionalidad, segmentar, vigilar; planificar la sustitución y documentar la aceptación temporal del riesgo.
6. Por ejemplo, el número y antigüedad de vulnerabilidades explotadas activamente (KEV) en activos expuestos o críticos, y el cumplimiento de SLA: reflejan el riesgo real y la capacidad de respuesta.
</details>

## Referencias

- Gartner, *Implement a Continuous Threat Exposure Management (CTEM) Program* (2022).
- FIRST: CVSS v4.0 Specification, EPSS: <https://www.first.org/epss/>
- CISA: Known Exploited Vulnerabilities Catalog, BOD 22-01, SSVC.
- NIST SP 800-40r4 (*Guide to Enterprise Patch Management Planning*).
- ENISA, European Vulnerability Database (EUVD).
- CCN-CERT, *CCN-STIC 817/818* y avisos de vulnerabilidades; INCIBE-CERT, avisos.
- RFC 9116 (`security.txt`).
