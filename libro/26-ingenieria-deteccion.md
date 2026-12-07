# Capítulo 26. Ingeniería de detección: Sigma, detection-as-code y cobertura ATT&CK

**Nivel:** 🟠 Avanzado → 🔴 Experto · **Tiempo estimado:** 16 horas · **Certificaciones relacionadas:** GCDA, GCTD (Cloud Threat Detection), **SC-200**, Splunk ES Admin, CDP de *Detection Engineering* (varios proveedores), certificación **MAD20** (MITRE ATT&CK Defender)

## Lo que aprenderás

- Qué es la **ingeniería de detección** y su ciclo de vida.
- Calidad de una detección: **precisión, cobertura, robustez**, y la **Pirámide del Dolor**.
- Escribir reglas **Sigma** y convertirlas a cualquier SIEM.
- **Detection-as-code**: repositorio, revisiones, pruebas automáticas, despliegue continuo.
- Validar detecciones con **emulación de adversarios** (Atomic Red Team, Caldera) y medir **cobertura ATT&CK**.
- Gestionar falsos positivos con método: **ajuste**, excepciones, documentación.
- Escribir buenas alertas: contexto, severidad, *runbook*.

> 💡 **Analogía.** Un ingeniero de detección es como el **diseñador de las alarmas de un museo**. No basta con poner un sensor que pita si alguien pasa por un pasillo (saltaría cada vez que pasa el vigilante). Hay que decidir **qué comportamiento es realmente sospechoso** (alguien que se acerca a un cuadro a las 3 de la madrugada), **probar** que la alarma salta cuando un actor simula el robo, **ajustar** para que no salte con la limpieza, y dejar **instrucciones claras** a quien la reciba.

---

## 26.1 El ciclo de vida de una detección

```mermaid
flowchart LR
    A[1 · Requisito<br/>amenaza, CTI, incidente,<br/>hueco de cobertura] --> B[2 · Investigación<br/>cómo funciona la técnica,<br/>qué telemetría deja]
    B --> C[3 · Desarrollo<br/>regla + pruebas<br/>+ documentación]
    C --> D[4 · Validación<br/>emulación del ataque,<br/>datos históricos]
    D --> E["5 · Despliegue<br/>a producción<br/>(detection-as-code)"]
    E --> F[6 · Monitorización<br/>volumen, FP, eficacia]
    F --> G[7 · Ajuste o<br/>retirada]
    G --> B
```

### ¿De dónde salen las ideas de detección?

- **Inteligencia de amenazas**: informes sobre grupos que atacan tu sector (cap. 30).
- **Incidentes propios** y *lecciones aprendidas*: «¿por qué no lo detectamos antes?».
- **Huecos de cobertura** en ATT&CK frente a las técnicas más usadas (informes anuales de Red Canary, Mandiant M-Trends, Picus Red Report, CrowdStrike…).
- **Ejercicios de Red Team / Purple Team**.
- **Repositorios públicos**: SigmaHQ, Elastic detection-rules, Splunk Security Content, Microsoft Sentinel (GitHub), reglas de Chronicle, KQL de la comunidad.

---

## 26.2 Calidad de una detección

### La Pirámide del Dolor

![Pirámide del Dolor de David Bianco](img/piramide-dolor.svg)

Cuanto más arriba detectes, **más le cuesta al atacante evitarte**:

| Nivel | Ejemplo | Coste para el atacante de cambiarlo |
|---|---|---|
| **Hashes** | SHA-256 de un ejecutable | Trivial (cambiar un byte) |
| **Direcciones IP** | 203.0.113.77 | Fácil |
| **Nombres de dominio** | update-cdn-check.com | Sencillo |
| **Artefactos de red/host** | User-Agent concreto, nombre de named pipe, clave de registro | Molesto |
| **Herramientas** | Mimikatz, Cobalt Strike, Rubeus | Difícil (cambiar de herramienta) |
| **TTP** (tácticas, técnicas, procedimientos) | «Leer la memoria de LSASS», «Kerberoasting» | **Muy difícil**: tendría que cambiar su forma de operar |

> 📌 **Clave.** Los IOC (hash, IP, dominio) son útiles y baratos, pero **caducan rápido**. Las detecciones de valor duradero se basan en **comportamientos (TTP)**: «un proceso que no es de sistema abre LSASS con permisos de lectura de memoria», no «se ejecutó mimikatz.exe».

### Propiedades de una buena detección

| Propiedad | Pregunta |
|---|---|
| **Precisión** | ¿Cuántas de sus alertas son verdaderos positivos? |
| **Sensibilidad / cobertura** | ¿Detecta las variantes de la técnica (otras herramientas, otros parámetros)? |
| **Robustez** | ¿Es fácil de evadir (renombrar un binario, cambiar mayúsculas, ofuscar argumentos)? |
| **Rendimiento** | ¿Cuesta mucho ejecutarla en el SIEM? |
| **Accionabilidad** | ¿El analista sabe qué hacer cuando salta? |
| **Mantenibilidad** | ¿Está documentada, versionada y probada? |

> ⚠️ **Evasiones típicas** que tu regla debe tener en cuenta: binarios **renombrados** (usa `OriginalFileName` del PE en lugar del nombre del fichero), argumentos con **otras grafías** (`-enc`, `-EncodedCommand`, `-e`, `/e`, `-ec`, `^`, comillas, guiones Unicode), rutas alternativas, ejecución a través de **LOLBins** (`rundll32`, `regsvr32`, `mshta`, `msbuild`…), y uso de APIs en lugar de herramientas.

---

## 26.3 Sigma: el lenguaje común de las detecciones

**Sigma** es un formato **genérico y abierto** (YAML) para describir detecciones sobre logs, que se **convierte** al lenguaje de cada SIEM. Es a los logs lo que **YARA** es a los ficheros y **Snort/Suricata** a la red.

```yaml
title: PowerShell con comando codificado lanzado por una aplicación de Office
id: 6f7c1b2e-3a4d-4e5f-9a8b-1c2d3e4f5a6b
status: experimental
description: >
  Detecta PowerShell iniciado por Word, Excel, PowerPoint u Outlook con parámetros de comando
  codificado o descarga, patrón habitual de documentos maliciosos (macros, explotación).
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: Equipo de Detección - Laboratorio
date: 2026-12-07
tags:
  - attack.execution
  - attack.t1059.001
  - attack.initial-access
  - attack.t1566.001
logsource:
  category: process_creation
  product: windows
detection:
  padre_office:
    ParentImage|endswith:
      - '\WINWORD.EXE'
      - '\EXCEL.EXE'
      - '\POWERPNT.EXE'
      - '\OUTLOOK.EXE'
  powershell:
    - Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  argumentos_sospechosos:
    CommandLine|contains|windash:
      - ' -enc'
      - ' -ec '
      - ' -encodedcommand'
      - 'DownloadString'
      - 'Invoke-WebRequest'
      - 'IEX'
  condition: padre_office and powershell and argumentos_sospechosos
falsepositives:
  - Complementos de Office legítimos que invocan PowerShell (poco frecuente; documentar excepciones)
level: high
```

| Sección | Contenido |
|---|---|
| `logsource` | Tipo de log (categoría `process_creation`, `network_connection`, `registry_set`…; producto `windows`, `linux`, `aws`, `azure`…) |
| `detection` | **Selecciones** (mapas de campo → valores) con **modificadores** (`contains`, `startswith`, `endswith`, `re`, `base64offset`, `windash`, `all`, `cidr`…) y una **condición** lógica |
| `falsepositives`, `level`, `tags` | Contexto, severidad y mapeo ATT&CK |

### Convertir Sigma con `sigma-cli` (pySigma)

```bash
$ pipx install sigma-cli
$ sigma plugin install splunk microsoft365defender kusto elasticsearch
$ sigma check reglas/                                    # valida sintaxis y buenas prácticas
$ sigma convert -t kusto -p microsoft_xdr reglas/office_powershell.yml          # KQL para Defender XDR
$ sigma convert -t splunk -p splunk_windows reglas/office_powershell.yml        # SPL
$ sigma convert -t esql reglas/office_powershell.yml                            # ES|QL (Elastic)
```

![Conversión de una regla Sigma a KQL y SPL](capturas/sigma-convert.svg)

> 💡 **SigmaHQ** (<https://github.com/SigmaHQ/sigma>) contiene **más de 3.000 reglas** mantenidas por la comunidad. No reinventes la rueda: parte de ellas, **adáptalas a tu entorno** y pruébalas.

---

## 26.4 Detection-as-code

Tratar las detecciones **como software**: en un **repositorio Git**, con **revisión por pares**, **pruebas automáticas** y **despliegue continuo** (CI/CD) al SIEM.

```text
detecciones/
├── reglas/
│   ├── windows/
│   │   └── office_powershell.yml          # regla Sigma
│   └── cloud/
│       └── aws_cloudtrail_stoplogging.yml
├── pruebas/
│   ├── office_powershell/
│   │   ├── positivo_01.json               # evento que DEBE disparar la regla
│   │   └── negativo_01.json               # evento legítimo que NO debe dispararla
├── runbooks/
│   └── office_powershell.md               # qué hacer cuando salta
├── excepciones/
│   └── office_powershell.yml              # FP conocidos, con justificación y caducidad
└── .github/workflows/ci.yml               # validar, probar, convertir, desplegar
```

```yaml
# .github/workflows/ci.yml (simplificado)
name: detecciones
on: [pull_request, push]
permissions: { contents: read }
jobs:
  validar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha>
      - run: pipx install sigma-cli && sigma plugin install kusto
      - run: sigma check reglas/
      - run: python pruebas/ejecutar_pruebas.py      # comprueba positivos y negativos
      - run: sigma convert -t kusto -p microsoft_xdr reglas/ -o build/kql/
  desplegar:
    needs: validar
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    environment: produccion                          # requiere aprobación
    steps:
      - run: echo "Desplegar build/kql a Sentinel con la API o Terraform/Bicep"
```

| Beneficio | Por qué importa |
|---|---|
| **Historial** | Quién cambió qué regla, cuándo y por qué |
| **Revisión** | Cuatro ojos antes de producción |
| **Pruebas** | Una regla rota no llega a producción; las regresiones se detectan |
| **Reproducibilidad** | El SIEM se puede reconstruir desde el repositorio |
| **Colaboración** | Analistas e ingenieros trabajan con el mismo flujo que los desarrolladores |

Herramientas que ayudan: proyectos de Sentinel *repositories*, **Terraform** (proveedores de Sentinel, Splunk, Elastic), **Elastic detection-rules CLI**, **Splunk contentctl**, *Panther*, *Detection Studio*…

---

## 26.5 Validar: emulación de adversarios

Una regla que no se ha visto saltar **no se sabe si funciona**. Valídala reproduciendo la técnica en el laboratorio:

| Herramienta | Descripción |
|---|---|
| **Atomic Red Team** (Red Canary) | Biblioteca de **pruebas pequeñas** por técnica ATT&CK, ejecutables con `Invoke-AtomicRedTeam` |
| **MITRE Caldera** | Plataforma de emulación automatizada de adversarios, con agentes y perfiles |
| **Stratus Red Team** | Técnicas para AWS, Azure, GCP y Kubernetes (cap. 19) |
| **Plataformas BAS** (*Breach and Attack Simulation*) | Comerciales: SafeBreach, Picus, AttackIQ, Cymulate |
| **Planes de emulación** del **Center for Threat-Informed Defense** | Emulan grupos concretos (FIN6, APT29, menuPass…) |

```powershell
# Atomic Red Team en WS01 (laboratorio)
PS C:\> IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
PS C:\> Install-AtomicRedTeam -getAtomics
PS C:\> Invoke-AtomicTest T1059.001 -ShowDetailsBrief           # listar pruebas de la técnica
PS C:\> Invoke-AtomicTest T1059.001 -TestNumbers 1,2 -CheckPrereqs
PS C:\> Invoke-AtomicTest T1059.001 -TestNumbers 1,2            # ejecutar
PS C:\> Invoke-AtomicTest T1059.001 -TestNumbers 1,2 -Cleanup   # limpiar
```

> ⚠️ Ejecuta estas pruebas **solo en tu laboratorio** o con **autorización explícita** en producción (en ejercicios Purple Team planificados), porque algunas modifican el sistema, desactivan protecciones o descargan herramientas.

### Purple Team

Ejercicio colaborativo en el que el **Red Team** ejecuta técnicas **una a una** y el **Blue Team** observa en tiempo real: ¿se registró? ¿Se alertó? ¿Con qué contexto? Cada técnica termina en **detectada / registrada pero no alertada / no visible**, y genera tareas de mejora. Herramientas como **VECTR** ayudan a registrar los resultados.

---

## 26.6 Medir la cobertura con ATT&CK

**ATT&CK Navigator** permite colorear la matriz con tus detecciones (y compararla con las técnicas de los grupos que te preocupan). **DeTT&CT** (*Detect Tactics, Techniques & Combat Threats*) ayuda a puntuar la **visibilidad** (¿tengo los logs?) y la **detección** (¿tengo reglas?) por técnica.

![Cobertura de detecciones sobre la matriz ATT&CK](img/cobertura-attack.svg)

> ⚠️ **Cuidado con las métricas de cobertura**: «tengo una regla para T1059» no significa que detectes **todas** las formas de ejecutar comandos. Mide la cobertura por **procedimientos** probados (cuántas variantes atómicas detectas), no solo por técnicas marcadas.

---

## 26.7 Gestionar falsos positivos

| Paso | Acción |
|---|---|
| 1 | **Medir**: volumen de alertas y porcentaje de FP por regla (cada cierre de alerta debe registrar el motivo) |
| 2 | **Entender**: ¿por qué es un FP? ¿Software legítimo, un administrador, un proceso de negocio? |
| 3 | **Ajustar con precisión**: excluir por la combinación más específica posible (ruta + firma + usuario + equipo), **nunca** por algo que el atacante pueda imitar fácilmente (solo el nombre del proceso o una ruta escribible) |
| 4 | **Documentar** la excepción: motivo, quién la aprobó, **fecha de caducidad** |
| 5 | **Revisar** periódicamente las excepciones |
| 6 | Si la regla sigue siendo ruidosa: bajar su severidad, convertirla en **señal de riesgo** (RBA, cap. 25) en lugar de alerta, o usarla para *hunting* |

> 📌 **Clave.** El objetivo **no** es «cero falsos positivos» (implicaría perder verdaderos positivos), sino que **cada alerta merezca el tiempo** de un analista. Si una regla genera 200 alertas al día y nadie las mira, es peor que no tenerla: entrena al equipo a ignorar.

### Anatomía de una buena alerta

| Elemento | Ejemplo |
|---|---|
| **Título claro** | «PowerShell codificado lanzado por Word en WS01 (agarcia)» |
| **Severidad** justificada | Alta: patrón de acceso inicial con ejecución |
| **Entidades** | Usuario, equipo, proceso, hash, IP/dominio |
| **Contexto** | ¿Es admin? ¿Equipo crítico? ¿Alertas previas? |
| **Evidencia** | Línea de comandos completa (y decodificada), árbol de procesos |
| **Técnicas ATT&CK** | T1566.001, T1059.001 |
| **Runbook** | Pasos de triaje: decodificar, revisar conexiones del proceso, revisar el correo origen, aislar si se confirma |

## 26.8 Práctica integrada

> 🧪 **Práctica 26.1 — Tu primera regla de principio a fin.**
> 1. Elige la técnica **T1053.005** (tarea programada).
> 2. Ejecuta los *atomics* en WS01 y observa los eventos que generan (Sysmon 1, Security 4698, TaskScheduler 106).
> 3. Escribe una regla **Sigma** que detecte tareas creadas con `schtasks.exe /create` que ejecuten desde rutas de usuario (`\AppData\`, `\Temp\`, `\Users\Public\`) o con PowerShell.
> 4. Conviértela a tu SIEM y despliégala.
> 5. Crea un evento positivo y uno negativo como pruebas.
> 6. Escribe el *runbook*.

> 🧪 **Práctica 26.2 — Detection-as-code.** Crea un repositorio con la estructura de 26.4, tres reglas Sigma y un workflow de CI que valide con `sigma check`, ejecute pruebas y convierta a tu SIEM. Haz un *pull request* que rompa una regla y verifica que el CI lo bloquea.

> 🧪 **Práctica 26.3 — Mapa de cobertura.** Exporta tus reglas a una capa de **ATT&CK Navigator** (pySigma tiene un *backend* para ello, o con un script que lea los `tags`). Compárala con las técnicas de un grupo que ataque a tu sector y prioriza tres huecos.

## Resumen

- Ingeniería de detección = **ciclo de vida**: requisito → investigación → desarrollo → validación → despliegue → monitorización → ajuste.
- **Pirámide del Dolor**: prioriza **TTP** frente a IOC; usa `OriginalFileName`, considera variantes y evasiones.
- **Sigma**: formato abierto convertible a KQL, SPL, ES|QL…; parte de **SigmaHQ**.
- **Detection-as-code**: Git, revisión, pruebas, CI/CD.
- **Valida** con Atomic Red Team, Caldera, Stratus; **Purple Team**; mide cobertura con ATT&CK Navigator/DeTT&CT por procedimientos.
- Falsos positivos: medir, entender, excluir con precisión, documentar con caducidad, convertir en señales de riesgo.

## Autoevaluación

1. ¿Por qué una detección basada en un hash está en lo más bajo de la Pirámide del Dolor?
2. ¿Qué campo de Sysmon ayuda a detectar binarios renombrados?
3. ¿Qué hace el modificador `windash` en Sigma?
4. Nombra tres ventajas de *detection-as-code*.
5. ¿Qué es un ejercicio Purple Team?
6. ¿Por qué no hay que excluir un falso positivo solo por el nombre del proceso?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque el atacante puede cambiar el hash con un cambio mínimo en el fichero; el coste de evadirla es casi nulo.
2. `OriginalFileName` (nombre original en los metadatos del PE), que no cambia al renombrar el fichero.
3. Genera variantes del parámetro con distintos tipos de guion (`-`, `/`, guiones Unicode), que Windows acepta indistintamente.
4. Historial de cambios, revisión por pares, pruebas automáticas, despliegue reproducible y colaboración.
5. Un ejercicio colaborativo donde el equipo ofensivo ejecuta técnicas y el defensivo comprueba en tiempo real la visibilidad y detección, generando mejoras.
6. Porque el atacante puede nombrar su binario igual que el proceso excluido y pasar desapercibido; hay que combinar ruta, firma, hash, usuario o equipo.
</details>

## Referencias

- Florian Roth y comunidad, *Sigma specification* y SigmaHQ.
- David J. Bianco, *The Pyramid of Pain* (2013).
- Red Canary, *Threat Detection Report* (anual) y Atomic Red Team.
- MITRE ATT&CK, ATT&CK Navigator, *Center for Threat-Informed Defense* (planes de emulación, *Summiting the Pyramid*).
- Palantir, *Alerting and Detection Strategy (ADS) Framework*.
- Splunk Security Content, Elastic detection-rules, Microsoft Sentinel GitHub.
