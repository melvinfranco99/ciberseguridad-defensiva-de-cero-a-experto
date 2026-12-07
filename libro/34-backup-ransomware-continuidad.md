# Capítulo 34. Copias de seguridad, ransomware y continuidad de negocio

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 8 horas · **Certificaciones relacionadas:** ISO 22301 Lead Implementer/Auditor, DRI CBCP, BCI CBCI, Veeam VMCE, CISSP (dominio 7), CISM

## Lo que aprenderás

- Por qué las copias de seguridad son **el control más importante contra el ransomware** y por qué los atacantes **van a por ellas primero**.
- La regla **3-2-1-1-0**, **inmutabilidad**, copias **aisladas** (*air gap*) y protección del sistema de backup.
- **RPO**, **RTO**, **MTD** y el **análisis de impacto en el negocio** (BIA).
- **Plan de continuidad** (BCP) y **plan de recuperación ante desastres** (DRP); norma **ISO 22301**.
- Pruebas de restauración y **recuperación de Active Directory**.
- Copias de **SaaS** (Microsoft 365, Google Workspace) y **nube**.
- Una **guía antirransomware** integral que resume todo el libro.

> 💡 **Analogía.** Las copias de seguridad son el **paracaídas**. Nadie lo quiere usar, pero cuando hace falta, tiene que **abrirse a la primera**. Y los atacantes de ransomware lo saben: antes de empujarte del avión, **cortan las cuerdas del paracaídas** (borran o cifran las copias). Por eso no basta con tener paracaídas: tiene que estar **guardado donde no puedan llegar** y lo tienes que haber **probado**.

---

## 34.1 La regla 3-2-1-1-0

![Regla 3-2-1-1-0 de copias de seguridad](img/regla-backup.svg)

| Número | Significado |
|---|---|
| **3** | Tres copias de los datos (el original + 2 copias) |
| **2** | En **dos soportes o tecnologías** distintos (disco + cinta/objeto en la nube) |
| **1** | Al menos **una copia fuera** de las instalaciones (*offsite*) |
| **1** | Al menos **una copia inmutable o desconectada** (*offline/air-gapped*) |
| **0** | **Cero errores** en las pruebas de restauración verificadas |

### Inmutabilidad y aislamiento

| Tecnología | Cómo protege |
|---|---|
| **Almacenamiento de objetos con bloqueo** (S3 Object Lock en modo *compliance*, Azure Blob inmutable, Wasabi, MinIO) | Ni siquiera el administrador (ni el atacante con sus credenciales) puede borrar o modificar antes de la fecha de retención |
| **Repositorios Linux endurecidos** (p. ej., *Veeam Hardened Repository*: XFS con atributo inmutable, sin SSH, credenciales de un solo uso) | El servidor de backup comprometido no puede borrar las copias |
| **Cinta (LTO) fuera de línea** con *WORM* | Aislamiento físico real |
| **Bóvedas aisladas** (*cyber vault*, *clean room*) | Copias en un entorno separado con acceso muy restringido y ventanas de replicación |
| **Copias en la nube de otra cuenta/tenant** con políticas que impiden borrar (AWS Backup *Vault Lock*, Azure Backup con *soft delete* + inmutabilidad + *Multi-User Authorization*) | El atacante que domina tu cuenta principal no llega |

### Protege el sistema de backup como Tier 0

Los grupos de ransomware buscan activamente la consola de backup (Veeam, Commvault, Veritas, NAS de Synology/QNAP…) para **borrar copias** y explotan sus vulnerabilidades (varias de Veeam Backup & Replication están en el catálogo **KEV**).

| Medida | Detalle |
|---|---|
| **Fuera del dominio de producción** | Servidor de backup en un grupo de trabajo o dominio separado; credenciales distintas; nada de «Domain Admins» como administradores del backup |
| **MFA** en la consola de backup | |
| **Red de backup segmentada** | Solo los flujos necesarios; la consola no accesible desde la red de usuarios |
| **Parches urgentes** | Software de backup = objetivo prioritario |
| **Cuatro ojos** para borrados (*Multi-User Authorization*, aprobación) | |
| **Alertas** | Borrado de trabajos o puntos de restauración, cambios de retención, desactivación de inmutabilidad, logins fuera de horario |
| **Cifrado** de las copias | Contra robo de datos (las copias también contienen todo lo sensible) |

> 🔍 **Detección temprana de ransomware en la infraestructura de backup:** `vssadmin delete shadows /all /quiet`, `wmic shadowcopy delete`, `wbadmin delete catalog -quiet`, `bcdedit /set {default} recoveryenabled No`, borrado de *restore points* en la consola, cambios en políticas de retención, accesos a la consola desde equipos de usuario. Varios fabricantes de backup detectan además **cambios anómalos de entropía** en los datos copiados (indicador de cifrado).

---

## 34.2 BIA, RPO y RTO

![RPO y RTO en una línea temporal](img/rpo-rto.svg)

| Concepto | Pregunta | Ejemplo |
|---|---|---|
| **RPO** (*Recovery Point Objective*) | ¿Cuántos **datos** (tiempo) podemos permitirnos perder? | 15 minutos para el ERP → copias o réplica cada 15 min |
| **RTO** (*Recovery Time Objective*) | ¿En cuánto **tiempo** debe volver a funcionar? | 4 horas para la web de pedidos |
| **MTD / MTPD** (*Maximum Tolerable Downtime*) | ¿A partir de cuándo el daño es **inaceptable** para la organización? | 48 h para la facturación |
| **WRT** (*Work Recovery Time*) | Tiempo para verificar y reintegrar datos tras restaurar | RTO + WRT ≤ MTD |

### Análisis de impacto en el negocio (BIA)

1. Identificar **procesos de negocio** críticos (no sistemas: «cobrar a clientes», «atender urgencias», «fabricar»).
2. Para cada proceso, estimar el **impacto** de su interrupción en el tiempo (económico, legal, reputacional, seguridad de las personas).
3. Determinar **MTD**, **RTO** y **RPO**.
4. Identificar **dependencias**: sistemas, datos, personas, proveedores, instalaciones… (¡y **Active Directory**, DNS, red, identidad, que lo sostienen todo!).
5. Priorizar el **orden de recuperación**.

| Proceso | MTD | RTO | RPO | Sistemas | Dependencias críticas |
|---|---|---|---|---|---|
| Venta online | 24 h | 4 h | 15 min | Web, ERP, pasarela de pago | DNS, AD, red, proveedor de pago |
| Nóminas | 5 días | 48 h | 24 h | ERP RR. HH. | AD, banco |
| Correo | 48 h | 8 h | 1 h | Microsoft 365 | Entra ID |
| Producción en planta | 8 h | 2 h | 1 h | SCADA, MES | Red OT, historiador |

---

## 34.3 Continuidad (BCP) y recuperación ante desastres (DRP)

| Plan | Alcance |
|---|---|
| **BCP** (*Business Continuity Plan*) | Cómo **seguir operando** el negocio durante una disrupción (procedimientos manuales, sedes alternativas, proveedores alternativos, comunicación) |
| **DRP** (*Disaster Recovery Plan*) | Cómo **recuperar la tecnología** (sistemas, datos, infraestructura) |
| **IRP** (cap. 28) | Cómo **responder** a un incidente de seguridad |
| **Plan de crisis** | Cómo **gobierna la dirección** la situación y comunica |

**ISO 22301** (sistemas de gestión de la continuidad de negocio) proporciona el marco certificable; en España, el **ENS** exige medidas de continuidad (op.cont) según la categoría del sistema, y **DORA** exige pruebas de resiliencia operativa digital al sector financiero.

### Estrategias de recuperación

| Estrategia | RTO típico | Coste |
|---|---|---|
| Restaurar desde copia | Horas–días | Bajo |
| **Sitio frío** (*cold site*) | Días–semanas | Bajo |
| **Sitio templado** (*warm*) | Horas | Medio |
| **Sitio caliente** (*hot*) / réplica activa | Minutos | Alto |
| **DR en la nube** (DRaaS, Azure Site Recovery, AWS Elastic Disaster Recovery) | Minutos–horas | Pago por uso |

> ⚠️ **Réplica ≠ copia de seguridad.** La réplica síncrona copia también el **cifrado del ransomware** y los borrados en segundos. La alta disponibilidad protege contra fallos de hardware, **no** contra ataques: necesitas copias con **versiones históricas** e **inmutables**.

---

## 34.4 Probar la restauración

| Tipo de prueba | Frecuencia orientativa |
|---|---|
| Restauración de ficheros sueltos | Mensual (automatizable) |
| Restauración completa de un servidor crítico en un entorno aislado | Trimestral |
| **Verificación automática** de copias (arranque de VM en *sandbox*: Veeam SureBackup y equivalentes) | Diaria/semanal |
| **Ejercicio de DR** completo (incluyendo procedimientos, personas y tiempos) | Anual |
| Recuperación de **Active Directory** en un entorno aislado | Anual |

> 📌 **Clave.** Mide el **tiempo real** de restauración en las pruebas: si restaurar 40 TB a través de la red lleva 3 días, tu RTO de 4 horas es ficción. Y verifica que las copias están **limpias** (sin el malware ni las persistencias del atacante) antes de restaurar en producción: escanea con EDR/YARA y revisa la línea temporal del incidente para elegir un punto anterior al compromiso.

### Recuperar Active Directory

AD es la base de casi todo: si cae, no funcionan los inicios de sesión, ni muchas aplicaciones, ni a veces el propio backup.

| Recomendación | Detalle |
|---|---|
| Copias de **estado del sistema** de al menos **dos DC** por dominio, frecuentes e inmutables | |
| Documentar y practicar la **recuperación de bosque** (*AD Forest Recovery* de Microsoft) | Restaurar un DC por dominio en red aislada, limpiar metadatos, **reset de krbtgt ×2**, contraseñas de administración, volver a promover el resto |
| Contraseña del **DSRM** conocida y custodiada | |
| **Claves BitLocker** y credenciales de emergencia **fuera de AD** (en una bóveda offline) | Si AD cae, ¿cómo desbloqueas los equipos? |
| Herramientas especializadas (Semperis ADFR, Quest Recovery Manager, Cohesity…) | Reducen la recuperación de días a horas |

---

## 34.5 Copias de SaaS y de la nube

| Servicio | Lo que ofrece el proveedor | Lo que te falta |
|---|---|---|
| **Microsoft 365** | Papelera, retención, historial de versiones, restauración de OneDrive/SharePoint a 30 días, *Microsoft 365 Backup* (servicio de pago) | Copias independientes a largo plazo, recuperación granular masiva, protección frente a errores de administración o borrados maliciosos con privilegios |
| **Google Workspace** | Papelera y restauración de 25 días por el administrador, Vault (retención, no backup) | Ídem |
| **Salesforce y otros SaaS** | Variable, a menudo limitado | Copia con herramientas de terceros |
| **IaaS/PaaS** | Snapshots y servicios de backup nativos (AWS Backup, Azure Backup) | **Copias en otra cuenta/suscripción** con bloqueo; recuerda que **IaC** (Terraform) permite reconstruir la infraestructura, pero **no los datos** |

> 📌 **Modelo de responsabilidad compartida aplicado al backup (cap. 18):** el proveedor garantiza la disponibilidad de **su** servicio; la recuperabilidad de **tus** datos ante borrados, errores o ataques es **responsabilidad tuya**.

---

## 34.6 Guía antirransomware: todo el libro en una página

| Fase del ataque | Controles clave | Capítulo |
|---|---|---|
| **Acceso inicial** (phishing, VPN/RDP, vulnerabilidades perimetrales, credenciales de infostealers) | MFA resistente a phishing en **todo** acceso remoto, parcheo urgente del perímetro (KEV), sin RDP expuesto, filtrado de correo, concienciación, EASM | 15, 17, 20, 32, 33 |
| **Ejecución y persistencia** | EDR en modo bloqueo con tamper protection, ASR, App Control, sin admin local, Sysmon | 10, 27 |
| **Escalada y credenciales** | LAPS, Credential Guard, LSA Protection, gMSA, Protected Users, tiering AD, PAM | 10, 12, 33 |
| **Movimiento lateral** | Segmentación, firewall de host entre estaciones, restringir SMB/RDP/WinRM, PAW | 13 |
| **Descubrimiento y exfiltración** | Detección de enumeración AD, control de salida (proxy/DNS), DLP, alertas de volumen y de rclone/MEGA | 14, 25, 30 |
| **Inhibir la recuperación** | **Copias inmutables y aisladas**, backup fuera del dominio, alertas de borrado de VSS/copias | 34 |
| **Impacto (cifrado)** | Protección anti-ransomware del EDR, Acceso controlado a carpetas, detección de cifrado masivo, **aislamiento rápido** | 27, 28 |
| **Recuperación** | BIA, RTO/RPO realistas, **pruebas de restauración**, recuperación de AD, plan de respuesta ensayado | 28, 34 |

> 🛡️ Si solo puedes hacer cinco cosas este año: **(1) MFA resistente a phishing en accesos remotos y administradores, (2) parchear el perímetro en días según KEV, (3) EDR en todos los equipos con alguien mirando 24/7 (propio o MDR), (4) copias inmutables y probadas, (5) un plan de respuesta ensayado con la dirección.**

## 34.7 Práctica integrada

> 🧪 **Práctica 34.1 — Copias inmutables en el laboratorio.** Instala **MinIO** (compatible S3) con **Object Lock** en modo *compliance* en SRV-LNX01 y configura **restic** o **Veeam Agent (Community)** para copiar WS01 y DC01 allí. Intenta borrar una copia con las credenciales del backup: debe fallar.

> 🧪 **Práctica 34.2 — Simulación de ransomware (segura).** En una VM de laboratorio con datos de prueba, usa un simulador seguro (como los *atomics* de T1486 o herramientas de simulación como el **RanSim** de KnowBe4) y comprueba: ¿lo detectó tu EDR/Wazuh? ¿Cuánto tardas en **restaurar** los datos desde la copia inmutable? Mide tu RTO real.

> 🧪 **Práctica 34.3 — BIA en miniatura.** Para una organización ficticia de 50 personas (o la tuya), identifica 5 procesos críticos, sus MTD/RTO/RPO, dependencias y orden de recuperación. Comprueba si tu estrategia de backup actual cumple esos objetivos.

## Resumen

- Regla **3-2-1-1-0**: una copia **inmutable o desconectada** y **cero errores** en pruebas.
- El sistema de backup es **Tier 0**: fuera del dominio, MFA, segmentado, parcheado, con alertas y aprobación para borrar.
- **BIA** → **MTD, RTO, RPO** por proceso; dependencias (AD, DNS, red).
- **BCP** (seguir operando), **DRP** (recuperar TI), ISO 22301; réplica ≠ copia.
- **Probar** restauraciones y medir tiempos reales; recuperar **AD** (bosque, krbtgt, DSRM, BitLocker fuera de AD).
- SaaS y nube: el proveedor no es tu backup; copias en otra cuenta con bloqueo.
- **Guía antirransomware** por fases del ataque.

## Autoevaluación

1. ¿Qué significa cada número de la regla 3-2-1-1-0?
2. ¿Por qué el servidor de backup no debe estar en el dominio de producción?
3. Diferencia entre RPO y RTO con un ejemplo.
4. ¿Por qué una réplica síncrona no protege del ransomware?
5. ¿Qué elementos necesitas fuera de AD para poder recuperarlo?
6. ¿Microsoft 365 hace copias de seguridad de tus datos?

<details>
<summary><strong>Soluciones</strong></summary>

1. 3 copias, 2 soportes distintos, 1 fuera de las instalaciones, 1 inmutable o desconectada, 0 errores en las pruebas de restauración.
2. Porque si el atacante compromete el dominio (Domain Admin), obtendría también el control del backup y podría borrar las copias.
3. RPO: datos máximos que se pueden perder (p. ej., 15 min ⇒ copias cada 15 min). RTO: tiempo máximo hasta recuperar el servicio (p. ej., 4 h).
4. Porque replica inmediatamente los ficheros cifrados y los borrados; no conserva versiones anteriores al ataque.
5. Copias de estado del sistema inmutables, la contraseña del DSRM, credenciales de emergencia, claves de recuperación de BitLocker y la documentación del procedimiento de recuperación del bosque, almacenadas de forma independiente.
6. Ofrece retención, papelera, versiones y restauraciones limitadas (y un servicio de backup de pago), pero la responsabilidad de garantizar la recuperabilidad de tus datos ante borrados o ataques es tuya; conviene una copia independiente.
</details>

## Referencias

- CISA, *#StopRansomware Guide*; NIST IR 8374 (*Ransomware Risk Management: CSF Profile*).
- INCIBE, *Ransomware: una guía de aproximación para el empresario*; CCN-CERT, *CCN-CERT BP/04 Ransomware*.
- ISO 22301:2019 e ISO/IEC 27031 (continuidad de las TIC).
- NIST SP 800-34r1 (*Contingency Planning Guide*).
- Microsoft, *Active Directory Forest Recovery Guide*.
- Veeam, *Ransomware Trends Report*; Sophos, *State of Ransomware* (anuales).
