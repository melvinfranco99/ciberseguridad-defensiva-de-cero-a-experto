# Capítulo 12. Active Directory: ataques y defensa

**Nivel:** 🟠 Avanzado · **Tiempo estimado:** 14 horas · **Certificaciones relacionadas:** GCIH, GCFA, SC-200 (Defender for Identity), CCD, BTL2, OSDA; (ofensivas para entender: CRTP, CRTO, OSCP)

## Lo que aprenderás

- La **anatomía de un compromiso de dominio** típico, de un PC infectado a *Domain Admin*.
- Para **cada ataque** clásico contra AD: qué es (con analogía), cómo se **detecta** (eventos, consultas KQL/SPL, Sigma) y cómo se **previene**:
  reconocimiento, *password spraying*, envenenamiento LLMNR y **NTLM relay**, **coerción** de autenticación, **volcado de LSASS**, **Pass-the-Hash/Ticket**, **Kerberoasting**, **AS-REP Roasting**, **delegaciones**, **AD CS (ESC1–ESC8…)**, **Shadow Credentials**, abuso de **ACL** y **GPO**, **DCSync**, robo de **NTDS.dit**, **Golden/Silver/Diamond Tickets**, persistencia en AD.
- Cómo **rotar krbtgt**, recuperar un dominio comprometido y usar **engaño** (cuentas trampa).
- Cómo priorizar: los **10 controles** que más reducen el riesgo de AD.

> ⚠️ **Enfoque defensivo.** Explicamos cada técnica al nivel necesario para **entenderla, detectarla y prevenirla**. Practícalas solo en tu laboratorio (cap. 6), por ejemplo con GOAD o con Atomic Red Team.

---

## 12.1 Anatomía de un compromiso de dominio

```mermaid
flowchart LR
    A[📧 Phishing / VPN sin MFA<br/>acceso a 1 PC] --> B[🔎 Reconocimiento AD<br/>BloodHound, LDAP]
    B --> C[🔑 Credenciales<br/>LSASS, Kerberoasting,<br/>spraying, relay]
    C --> D[↔️ Movimiento lateral<br/>PtH, RDP, PsExec, WMI]
    D --> E[👑 Privilegios de dominio<br/>DA, DCSync, AD CS]
    E --> F[🧷 Persistencia<br/>Golden Ticket, ACL,<br/>AdminSDHolder]
    F --> G[💣 Objetivo<br/>ransomware vía GPO,<br/>exfiltración]
```

En incidentes reales, este camino puede recorrerse en **horas**. Pero cada flecha deja huellas en los DC, en los endpoints y en la red. El trabajo del defensor es **cerrar los caminos** (prevención) y **ver los pasos** (detección).

> 💡 **Analogía del hotel.** El atacante entra en el hotel como cliente (un PC comprometido). Lee el directorio del hotel en recepción (reconocimiento), roba la tarjeta de una camarera (credenciales), recorre pasillos abriendo puertas (movimiento lateral), consigue la llave maestra del jefe de mantenimiento (Domain Admin) y luego **fabrica sus propias llaves maestras** para volver cuando quiera (Golden Ticket).

---

## 12.2 Reconocimiento del dominio

**Qué es.** Con cualquier cuenta del dominio, el atacante consulta por LDAP usuarios, grupos, equipos, sesiones, ACL, GPO, confianzas y SPN. Herramientas: **SharpHound/BloodHound**, **AdFind**, **PowerView**, `net group /domain`, `nltest`, **ADExplorer**.

| 🔍 Detección | 🛡️ Prevención / mitigación |
|---|---|
| Volúmenes anómalos de consultas LDAP desde un equipo (Defender for Identity: *Reconnaissance using directory services queries*) | Eliminar los **caminos de ataque** que el reconocimiento encontraría (BloodHound defensivo) |
| Enumeración de sesiones SMB (`NetSessionEnum`) a muchos equipos; consultas SAMR | Restringir **SAMR remoto** (GPO *Network access: Restrict clients allowed to make remote calls to SAM*) y NetSessionEnum (*NetCease*) |
| Ráfagas de comandos `net`, `nltest`, `whoami /groups`, `AdFind` en Sysmon/4688 | Cuentas trampa con atributos llamativos (ver 12.16) |
| Firma de herramientas en el EDR (SharpHound) | |

```kql
// KQL (Microsoft Defender XDR): ráfaga de comandos de reconocimiento en 10 minutos
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName in~ ("net.exe","net1.exe","nltest.exe","whoami.exe","dsquery.exe","adfind.exe","quser.exe","systeminfo.exe")
| summarize Comandos = make_set(ProcessCommandLine), Num = count() by DeviceName, AccountName, bin(Timestamp, 10m)
| where Num >= 5
```

---

## 12.3 Password spraying y fuerza bruta

**Qué es.** En vez de probar muchas contraseñas contra un usuario (que lo bloquearía), el atacante prueba **una contraseña común contra muchos usuarios** (`Invierno2026!`, `Empresa2026`), por debajo del umbral de bloqueo.

> 💡 **Analogía.** No intenta 100 llaves en una puerta (saltaría la alarma); prueba **la misma llave en 100 puertas**.

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| Muchos **4625** (o **4771** Kerberos con código `0x18`) de **muchas cuentas distintas** desde **una misma IP** en poco tiempo | **Contraseñas largas** y lista de contraseñas prohibidas (**Entra Password Protection** también on-premises) |
| 4776 con errores en ráfaga en el DC | Bloqueo de cuenta razonable (p. ej., 10 intentos / 15 min) |
| Proporción de cuentas distintas vs. intentos | **MFA** en todos los accesos externos; no exponer servicios con autenticación de AD a Internet sin protección |
| | Smart Lockout (Entra ID) para la nube |

```kql
// KQL (Sentinel con SecurityEvent): spraying = muchas cuentas distintas fallando desde la misma IP
SecurityEvent
| where TimeGenerated > ago(1h) and EventID == 4625
| summarize Cuentas = dcount(TargetUserName), Intentos = count(), Ejemplos = make_set(TargetUserName, 10) by IpAddress, bin(TimeGenerated, 15m)
| where Cuentas > 15
```

```spl
index=wineventlog EventCode=4625 earliest=-1h
| bin _time span=15m
| stats dc(TargetUserName) as cuentas count as intentos values(TargetUserName) as ejemplos by IpAddress _time
| where cuentas > 15
```

---

## 12.4 Envenenamiento LLMNR/NBT-NS y NTLM relay

**Qué es.** Cuando un equipo no encuentra un nombre por DNS (alguien escribe `\\servidro` mal), Windows pregunta a toda la red por **LLMNR** o **NBT-NS**. Una herramienta como **Responder** contesta «soy yo», y el equipo víctima le envía su **autenticación NTLM**. El atacante puede **crackear** la respuesta NTLMv2 o, peor, **reenviarla** (*relay*) en tiempo real a otro servidor (SMB, LDAP, HTTP de AD CS) para autenticarse como la víctima.

```mermaid
sequenceDiagram
    participant V as 💻 Víctima
    participant R as 😈 Atacante (Responder/ntlmrelayx)
    participant T as 🖥️ Servidor objetivo (sin firma SMB/LDAP)
    V->>V: \\servidro no existe en DNS
    V->>R: LLMNR broadcast: ¿quién es «servidro»?
    R-->>V: ¡Yo! (falso)
    V->>R: Autenticación NTLM
    R->>T: Reenvía la autenticación (relay)
    T-->>R: Acceso como la víctima ✔
```

**Coerción de autenticación.** El atacante también puede **obligar** a un servidor (¡incluso un DC!) a autenticarse contra él abusando de llamadas RPC legítimas: **PetitPotam** (MS-EFSRPC), **PrinterBug** (MS-RPRN, servicio de impresión), **DFSCoerce**, **ShadowCoerce**. Combinado con *relay* hacia el servicio web de AD CS (**ESC8**) o con delegación sin restricciones, puede llevar a comprometer el dominio.

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| Respuestas LLMNR/NBT-NS desde equipos que no son DNS (IDS, Zeek) | **Desactivar LLMNR, NBT-NS, mDNS** (cap. 10) |
| Autenticaciones (4624 tipo 3, NTLM) de una cuenta de equipo **desde una IP que no es la suya** | **Firma SMB obligatoria** en todos los equipos |
| Llamadas RPC a EFSRPC/RPRN contra DC (MDI, reglas de red) | **Firma LDAP** + **channel binding** (EPA) en DC |
| Defender for Identity: *Suspected NTLM relay*, *Suspected authentication coercion* | **EPA** en servicios HTTP (AD CS Web Enrollment, Exchange) o **eliminar** AD CS Web Enrollment si no se usa |
| | **Spooler desactivado en los DC**; filtros RPC para EFSRPC; reducir NTLM |

---

## 12.5 Robo de credenciales de la memoria (LSASS)

**Qué es.** El proceso **lsass.exe** guarda en memoria material de autenticación de los usuarios con sesión: hashes NT, tickets Kerberos y, en sistemas mal configurados, contraseñas en claro (WDigest). Con privilegios de administrador local, el atacante **vuelca la memoria** de LSASS (Mimikatz, ProcDump, `comsvcs.dll MiniDump`, Task Manager → «Crear archivo de volcado», nanodump…) y extrae las credenciales (T1003.001).

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| **Sysmon 10** (ProcessAccess) con `TargetImage` = `lsass.exe` y `GrantedAccess` sospechoso (`0x1010`, `0x1410`, `0x1FFFFF`) desde procesos no habituales | **Nadie administrador local**; LAPS |
| Creación de ficheros `.dmp` (Sysmon 11), en especial `lsass*.dmp` | **LSA Protection (RunAsPPL)** |
| Línea de comandos `comsvcs.dll, MiniDump`, `procdump -ma lsass` | **Credential Guard** |
| EDR: *Credential dumping* | **Regla ASR** de protección de LSASS |
| | WDigest desactivado; **Protected Users** para privilegiados; **tiering** (que no haya credenciales valiosas en equipos de usuario) |

```yaml
# Sigma (simplificada): acceso a la memoria de LSASS
title: Acceso sospechoso a LSASS
logsource: { product: windows, category: process_access }
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains: ['0x1010', '0x1410', '0x1438', '0x143a', '0x1fffff']
  filter_legit:
    SourceImage|endswith: ['\MsMpEng.exe', '\csrss.exe', '\wininit.exe', '\vmtoolsd.exe']
  condition: selection and not filter_legit
level: high
tags: [attack.credential_access, attack.t1003.001]
```

---

## 12.6 Pass-the-Hash, Pass-the-Ticket y Overpass-the-Hash

| Técnica | Qué hace | ATT&CK |
|---|---|---|
| **Pass-the-Hash (PtH)** | Usa el **hash NT** robado para autenticarse por NTLM sin conocer la contraseña | T1550.002 |
| **Overpass-the-Hash** (*Pass-the-Key*) | Usa el hash NT (RC4) o claves AES para **pedir un TGT** Kerberos | T1550.002 |
| **Pass-the-Ticket (PtT)** | Inyecta un **ticket Kerberos** robado (TGT o de servicio) en su sesión | T1550.003 |

> 💡 **Analogía.** Pass-the-Hash es como copiar la **huella de una llave** y fabricar un duplicado: no necesitas saber cómo se diseñó la llave (la contraseña), solo su forma (el hash).

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| 4624 **tipo 3** con paquete **NTLM** y `LogonProcessName` `NtLmSsp`, desde estaciones hacia otras estaciones/servidores en patrón inusual | **LAPS** (hashes locales distintos) |
| 4624 **tipo 9** (`NewCredentials`) con `seclogo` en el equipo de origen (típico de herramientas que inyectan credenciales) | **Bloquear tráfico SMB/RDP/WinRM entre estaciones** (firewall) |
| Peticiones de TGT con cifrado **RC4** (4768 con `0x17`) para cuentas que normalmente usan AES (overpass) | GPO: **denegar inicio de sesión de red a cuentas locales** |
| Tickets con duración anómala, o usados desde un equipo distinto al que los pidió (MDI) | **Credential Guard**, **Protected Users**, **tiering** |
| | Desactivar RC4 en Kerberos donde sea posible |

---

## 12.7 Kerberoasting

**Qué es.** Cualquier usuario del dominio puede pedir un **ticket de servicio** para cualquier SPN. Ese ticket va cifrado con la clave de la **cuenta que ejecuta el servicio**. Si es una **cuenta de usuario** (no de equipo, cuyas contraseñas son aleatorias de 120 caracteres) con **contraseña débil**, el atacante la crackea **offline** sin generar fallos de inicio de sesión (T1558.003). Las cuentas de servicio suelen tener muchos privilegios y contraseñas antiguas que «nunca caducan».

> 💡 **Analogía.** Pides en la expendedora una entrada para la atracción «SQL». La entrada viene **sellada con el sello del operario de SQL**. Te la llevas a casa y pruebas sellos con calma hasta dar con uno que encaje: ya tienes el sello (la contraseña) del operario.

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| **4769** con `TicketEncryptionType = 0x17` (RC4) para cuentas que soportan AES | **gMSA/dMSA** para servicios (contraseñas de 120 caracteres rotadas automáticamente) |
| Un usuario pidiendo tickets para **muchos SPN distintos** en poco tiempo | Si no es posible: contraseñas de **25+ caracteres** aleatorias para cuentas con SPN |
| Peticiones a un **SPN trampa** (*honey SPN*, ver 12.16) | **AES obligatorio** (`msDS-SupportedEncryptionTypes`), deshabilitar RC4 |
| Defender for Identity: *Suspected Kerberos SPN exposure* | Revisar y eliminar SPN innecesarios en cuentas de usuario; mínimo privilegio para cuentas de servicio |

```kql
// KQL (Sentinel, tabla SecurityEvent): posible Kerberoasting (RC4 y muchos SPN en poco tiempo)
SecurityEvent
| where EventID == 4769
| extend ed = parse_xml(EventData)
| mv-apply d = ed.EventData.Data on (summarize bag = make_bag(pack(tostring(d["@Name"]), tostring(d["#text"]))))
| extend Cifrado = tostring(bag.TicketEncryptionType), Servicio = tostring(bag.ServiceName),
         Usuario = tostring(bag.TargetUserName), IP = tostring(bag.IpAddress)
| where Cifrado == "0x17" and Servicio !endswith "$" and Servicio != "krbtgt"
| summarize SPNs = dcount(Servicio), Lista = make_set(Servicio, 20) by Usuario, IP, bin(TimeGenerated, 10m)
| where SPNs >= 3
```

```powershell
# Defensa: cuentas de usuario con SPN y antigüedad de su contraseña
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName,PasswordLastSet,'msDS-SupportedEncryptionTypes' |
  Select SamAccountName, PasswordLastSet, 'msDS-SupportedEncryptionTypes'
# Migrar a gMSA
New-ADServiceAccount -Name gmsa_sql -DNSHostName gmsa_sql.empresa.local -PrincipalsAllowedToRetrieveManagedPassword "SRV-SQL01$"
```

---

## 12.8 AS-REP Roasting

**Qué es.** Si una cuenta tiene activada la opción **«No pedir la autenticación previa de Kerberos»** (`DONT_REQ_PREAUTH`), cualquiera puede pedir un TGT en su nombre y el DC devuelve una respuesta cifrada con la clave del usuario, que se puede **crackear offline** (T1558.004).

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| **4768** con `PreAuthType = 0` para cuentas | Auditar y **quitar** la opción en todas las cuentas (`Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}`) |
| Peticiones AS-REQ de esas cuentas desde equipos inusuales | Contraseñas largas si hay excepción imprescindible |

---

## 12.9 Delegación de Kerberos

La **delegación** permite que un servicio (p. ej., una web) acceda a otro (p. ej., SQL) **en nombre del usuario**. Hay tres tipos, de más a menos peligroso:

| Tipo | Cómo funciona | Riesgo | Detección / prevención |
|---|---|---|---|
| **Sin restricciones** (*Unconstrained*) | El usuario envía **su TGT completo** al servidor, que lo guarda en memoria | Quien comprometa ese servidor obtiene los TGT de todos los que se conecten; combinado con **coerción** (PrinterBug) puede obtener el TGT **del DC** → DCSync | Eliminarla (salvo DC). Cuentas privilegiadas marcadas **«La cuenta es importante y no se puede delegar»** o en **Protected Users**. Auditar `TrustedForDelegation` |
| **Restringida** (*Constrained*, KCD) | Solo hacia servicios listados en `msDS-AllowedToDelegateTo` | Si se compromete la cuenta, puede suplantar a **cualquier usuario** ante esos servicios (S4U); el nombre de servicio del ticket puede alterarse | Mínimo número; revisar periódicamente |
| **Basada en recursos** (**RBCD**) | El recurso decide quién puede delegar en él (`msDS-AllowedToActOnBehalfOfOtherIdentity`) | Quien pueda **escribir ese atributo** de un equipo (GenericWrite) puede tomar el control de ese equipo | Vigilar cambios en ese atributo (5136); `ms-DS-MachineAccountQuota = 0` para que usuarios normales no puedan crear cuentas de equipo |

---

## 12.10 AD CS: los certificados como atajo a Domain Admin

**Active Directory Certificate Services** emite certificados que pueden usarse para **autenticarse en el dominio** (PKINIT). En 2021, SpecterOps publicó *Certified Pre-Owned*, describiendo configuraciones erróneas (**ESC1 a ESC8**, ampliadas después hasta ESC16) extremadamente comunes que permiten a un usuario normal **convertirse en Domain Admin**.

| ID | Configuración vulnerable | Idea |
|---|---|---|
| **ESC1** | Plantilla que permite al solicitante **especificar el sujeto** (SAN) + EKU de autenticación de cliente + inscripción para usuarios normales | Un usuario pide un certificado «a nombre de» un Domain Admin |
| **ESC2 / ESC3** | Plantillas con EKU «Cualquier propósito» o de **agente de inscripción** | Similar |
| **ESC4** | Permisos de escritura sobre una **plantilla** | Convertirla en ESC1 |
| **ESC6** | Bandera `EDITF_ATTRIBUTESUBJECTALTNAME2` en la CA | Cualquier plantilla se vuelve ESC1 |
| **ESC7** | Permisos de administración sobre la **CA** | |
| **ESC8** | **NTLM relay** a la inscripción web HTTP de AD CS | Coerción de un DC + relay = certificado del DC |
| **ESC9–ESC16** | Debilidades en el mapeo de certificados, extensiones de seguridad, etc. | |

> 📌 **Clave.** Un certificado robado o fraudulento sigue siendo válido **aunque se cambie la contraseña** del usuario, hasta que caduque o se revoque. Es una persistencia muy potente.

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| Eventos de la CA **4886/4887** (solicitud/emisión) con **SAN distinto** del solicitante | Auditar con **Certipy** (modo *find*), **Locksmith** o **PSPKIAudit**, y corregir plantillas |
| 4768 con datos de certificado (`CertIssuerName`) para cuentas privilegiadas | Quitar *Supply in the request* en plantillas de autenticación; requerir **aprobación del administrador** de la CA |
| MDI: *Suspicious certificate usage* | Deshabilitar **Web Enrollment HTTP** o exigir HTTPS + EPA |
| | **Mapeo fuerte de certificados** (*strong certificate binding*, obligatorio en DC actualizados desde 2025) |
| | Tratar la CA como **Tier 0** |

```powershell
# Locksmith (defensivo): identifica configuraciones ESC en tu AD CS
PS C:\> Install-Module -Name Locksmith -Scope CurrentUser
PS C:\> Invoke-Locksmith -Mode 3     # informe con correcciones propuestas
```

---

## 12.11 Shadow Credentials

**Qué es.** El atributo `msDS-KeyCredentialLink` se usa para Windows Hello for Business. Quien pueda **escribir** en él (GenericWrite/GenericAll sobre una cuenta) puede añadir su propia clave y **autenticarse como esa cuenta** con PKINIT, sin cambiar su contraseña.

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| **5136** con modificación de `msDS-KeyCredentialLink` fuera del flujo normal de WHfB | Revisar quién tiene permisos de escritura sobre cuentas (BloodHound) |
| MDI: *Suspicious modification of msDS-KeyCredentialLink* | Grupos *Key Admins* mínimos |

---

## 12.12 Abuso de ACL y GPO

**Qué es.** Encadenar permisos mal asignados (cap. 11.8): `GenericAll` sobre un grupo privilegiado, `WriteDacl` sobre el dominio, `ForceChangePassword` sobre un administrador, **derechos de edición sobre una GPO** vinculada a servidores…

Un caso real frecuente en ransomware: tras obtener Domain Admin, el atacante **crea o modifica una GPO** que, al aplicarse, ejecuta en **todos los equipos** una tarea programada que despliega el cifrador (T1484.001).

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| **5136** (modificación de objeto) sobre grupos privilegiados, el objeto dominio, AdminSDHolder, GPO; **4728/4732/4756** (alta en grupos privilegiados) | **BloodHound defensivo**: buscar y cortar caminos hacia Tier 0 periódicamente |
| Cambios en ficheros de SYSVOL (`ScheduledTasks.xml`, `scripts.ini`) | Revisar permisos de delegación en OU y GPO |
| GPO creada/modificada fuera de ventana de cambios | Alertas inmediatas ante cualquier alta en *Domain Admins*, *Enterprise Admins*, *Administrators*, *Backup Operators*… |

```kql
// Alta en grupos privilegiados (Sentinel)
SecurityEvent
| where EventID in (4728, 4732, 4756)
| where TargetUserName in~ ("Domain Admins","Enterprise Admins","Schema Admins","Administrators","Backup Operators","Account Operators","Server Operators","DnsAdmins")
| project TimeGenerated, Computer, Grupo = TargetUserName, Miembro = MemberName, Actor = SubjectUserName
```

---

## 12.13 DCSync y robo de NTDS.dit

### DCSync

**Qué es.** Con los permisos de replicación (*Replicating Directory Changes* + *All*), el atacante **se hace pasar por un DC** y pide a otro DC, mediante el protocolo legítimo de replicación (MS-DRSR), los **hashes de cualquier cuenta**, incluida **krbtgt** (T1003.006). Sin tocar el disco del DC.

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| **4662** en el DC con las propiedades GUID de replicación `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` / `1131f6ad-…` (Get-Changes-All) y un **sujeto que no es una cuenta de DC** | Auditar quién tiene derechos de replicación sobre el dominio (solo DC y, si acaso, herramientas como Entra Connect con su cuenta específica) |
| Tráfico **DRSUAPI** (`DRSGetNCChanges`) desde una IP que **no es un DC** (IDS/Zeek, MDI: *Suspected DCSync attack*) | Proteger las cuentas que lo tienen como Tier 0 |

```kql
SecurityEvent
| where EventID == 4662
| where Properties has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2","1131f6ad-9c07-11d1-f79f-00c04fc2dcd2","89e95b76-444d-4c62-991a-0facbeda640c")
| where SubjectUserName !endswith "$"        // las cuentas de DC terminan en $
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, ObjectName
```

### Robo de NTDS.dit

Copiar `ntds.dit` + `SYSTEM` desde el DC mediante **instantáneas de volumen** (`vssadmin create shadow`, `diskshadow`), **`ntdsutil ifm`**, copias de seguridad del DC o del **hipervisor** (¡un administrador de VMware puede clonar el disco del DC!).

| 🔍 Detección | 🛡️ Prevención |
|---|---|
| Ejecución de `ntdsutil`, `vssadmin create shadow`, `diskshadow` en DC (4688/Sysmon 1) | Pocos administradores Tier 0; **PAW** |
| Ficheros `ntds.dit` en rutas inusuales (Sysmon 11) | Proteger y cifrar **copias de seguridad** de los DC |
| Evento 8222/Shadow copy en el DC | Tratar el **hipervisor** y la consola de backup como Tier 0 |

---

## 12.14 Golden, Silver y Diamond Tickets

| Ataque | Requiere | Qué fabrica | Persistencia |
|---|---|---|---|
| **Golden Ticket** (T1558.001) | Hash de **krbtgt** | **TGT falsos** para cualquier usuario (incluso inexistentes) con los grupos que quiera | Hasta que krbtgt se rote **dos veces** |
| **Silver Ticket** (T1558.002) | Hash de la cuenta de un **servicio** (o de un equipo) | **Tickets de servicio** falsos para ese servicio, **sin contactar con el DC** | Hasta que cambie la contraseña de esa cuenta (las de equipo rotan cada 30 días por defecto) |
| **Diamond / Sapphire Ticket** | Hash de krbtgt | Modifican un TGT **legítimo** (más sigiloso que el Golden) | Igual que el Golden |

> 💡 **Analogía.** El Golden Ticket es robar **la máquina de fabricar pulseras** del parque: puedes hacerte pulseras VIP con cualquier nombre cuando quieras. El Silver Ticket es robar **el sello de una sola atracción**: solo vale para esa, pero ni siquiera pasas por la taquilla.

| 🔍 Detección | 🛡️ Prevención / respuesta |
|---|---|
| **4769 sin 4768 previo** para ese usuario/equipo (ticket de servicio usado con un TGT no emitido por el DC) | Impedir el robo de krbtgt (todo lo anterior: DCSync, NTDS.dit, Tier 0) |
| Tickets con **duración anómala** (Mimikatz usa 10 años por defecto), cuentas inexistentes, campos del PAC incoherentes | **Rotar krbtgt** periódicamente (p. ej., cada 180 días) y **dos veces** tras un compromiso |
| MDI: *Suspected Golden Ticket usage* (varias variantes) | Validación del PAC (actualizaciones de 2021–2022, *PAC_REQUESTOR*), **refuerzo de cifrado AES** |
| Silver Ticket: inicios de sesión en un servidor **sin** el correspondiente 4769 en el DC | Rotar contraseñas de cuentas de servicio; gMSA |

### Rotación de krbtgt

```powershell
# Usa el script oficial de Microsoft "New-KrbtgtKeys.ps1" (modo simulación primero)
# Regla: resetear la contraseña de krbtgt, ESPERAR a que replique en todos los DC y
# al menos el tiempo de vida máximo de un TGT (10 h por defecto), y resetear otra vez.
PS C:\> .\New-KrbtgtKeys.ps1      # menú interactivo: modo 1 (informativo) → 2 (simulación) → 4 (real)
```

> ⚠️ **Por qué dos veces.** AD guarda la contraseña **actual y la anterior** de krbtgt (para no invalidar de golpe los TGT en vuelo). Tras un solo cambio, los Golden Tickets firmados con la clave robada (ahora «la anterior») **siguen siendo válidos**. Pero hacer los dos cambios **seguidos** invalida todos los TGT legítimos y puede romper servicios: espera entre ambos.

---

## 12.15 Otras técnicas de persistencia en AD

| Técnica | Idea | Detección |
|---|---|---|
| **AdminSDHolder** | Añadir un ACE en AdminSDHolder que se propaga a todos los privilegiados | 5136 sobre `CN=AdminSDHolder` |
| **SID History** | Añadir el SID de *Domain Admins* en el `sIDHistory` de una cuenta normal | 4765/4766; auditar `sIDHistory` no vacío |
| **DCShadow** | Registrar un DC falso temporal para inyectar cambios sin logs normales | Altas de objetos `nTDSDSA`/SPN de DC inusuales (MDI: *Suspected DCShadow*) |
| **Skeleton Key** | Parche en memoria de LSASS del DC: una contraseña maestra para todas las cuentas | Carga de módulos en LSASS del DC; LSA Protection en DC |
| **Cuentas o GPO ocultas**, delegaciones raras, certificados de larga duración | | Revisiones periódicas con PingCastle/BloodHound; inventario de certificados emitidos |
| **Directorio sincronizado a la nube** | Pivotar a Entra ID (Entra Connect, AD FS → *Golden SAML*) | Cap. 20 |

---

## 12.16 Engaño (deception): trampas para atacantes

Las **cuentas y objetos trampa** (*honeytokens*) son una de las detecciones con **menos falsos positivos** que existen: nadie legítimo debería tocarlos nunca.

| Trampa | Cómo | Qué detecta |
|---|---|---|
| **Usuario con SPN falso** (*honey SPN*) | Cuenta deshabilitada o sin uso con un SPN creíble (`MSSQLSvc/srv-legacy01:1433`) | Kerberoasting (4769 para ese SPN) |
| **Usuario sin preautenticación** | Cuenta sin uso con `DONT_REQ_PREAUTH` | AS-REP Roasting (4768) |
| **Administrador falso** | Cuenta llamativa (`adm_backup_old`) con `adminCount=1` y descripción tentadora, sin privilegios reales | Cualquier 4624/4625/4768 de esa cuenta |
| **Credenciales falsas en memoria** | Inyectar credenciales falsas en LSASS de algunos equipos | Uso de esa credencial en la red |
| **Ficheros y carpetas cebo** (*canary files*) | `contraseñas.xlsx` en un recurso compartido con auditoría de acceso (o un *Canarytoken*) | Recolección/exfiltración, ransomware |
| **Objetos de AD con ACE de auditoría (SACL)** | SACL de lectura en un objeto cebo | Enumeración (4662) |

> 💡 Herramientas gratuitas: **Canarytokens** (Thinkst), **ADCanaries**, y las capacidades de *honeytoken* de Defender for Identity.

---

## 12.17 Recuperación de un dominio comprometido

Si un atacante ha tenido **Domain Admin**, debes asumir que ha podido dejar persistencia en cualquier parte. Opciones:

1. **Contención y erradicación profunda** (lo más habitual): aislar, identificar el alcance con forense, eliminar persistencias (cuentas, ACL, GPO, certificados, delegaciones, tareas), **rotar krbtgt dos veces**, resetear contraseñas de **todas** las cuentas privilegiadas y de servicio (y, según el caso, de todos los usuarios y cuentas de equipo), revisar AD CS (revocar certificados, rotar la CA si fue comprometida), reconstruir los **DC** si hay duda.
2. **Recuperación del bosque** (*Forest Recovery*): restaurar desde una copia de seguridad **anterior al compromiso** y aislada, siguiendo la guía oficial de Microsoft. Requiere **haberla planificado y probado antes**.
3. **Bosque nuevo** («*greenfield*»): en compromisos masivos o persistentes, migrar a un AD limpio.

> 📌 **Clave.** Ten copias de seguridad **del estado del sistema de al menos dos DC por dominio**, **desconectadas/inmutables** y probadas, y un procedimiento de recuperación del bosque documentado. Recuerda Maersk (cap. 5).

---

## 12.18 Los 10 controles con más impacto en la seguridad de AD

| # | Control | Mitiga |
|---|---|---|
| 1 | **Tiering** real + **PAW** para Tier 0 + pocas cuentas privilegiadas | Casi todo el robo de credenciales privilegiadas |
| 2 | **LAPS** y sin administradores locales | PtH, movimiento lateral |
| 3 | **Credential Guard + LSA Protection + ASR LSASS** | Volcado de LSASS |
| 4 | **gMSA** para servicios / contraseñas de 25+ caracteres + AES | Kerberoasting |
| 5 | **Firma SMB/LDAP, channel binding, LLMNR/NBT-NS fuera, Spooler fuera de DC, reducción de NTLM** | Relay, coerción |
| 6 | **AD CS auditado y corregido** (ESC1–ESC16) | Escalada por certificados |
| 7 | **Revisión de ACL y delegaciones** (BloodHound/PingCastle trimestral) | Caminos de ataque |
| 8 | **Protected Users** y «cuenta importante, no delegable» para privilegiados | Delegación, NTLM, RC4 |
| 9 | **Monitorización de los DC** (auditoría avanzada + MDI o equivalente + SIEM) con alertas para los eventos de este capítulo | Detección temprana |
| 10 | **Copias del bosque** inmutables + plan de recuperación probado + rotación de krbtgt | Recuperación |

## 12.19 Práctica integrada

> 🧪 **Práctica 12.1 — Purple Team de AD en tu laboratorio.**
> Para cada técnica, ejecútala en el laboratorio (con Atomic Red Team o las herramientas de GOAD), busca la evidencia y escribe/ajusta la detección:
>
> | Técnica | Atomic / herramienta | Evento a buscar | ¿Detectado? | Regla |
> |---|---|---|---|---|
> | Password spraying | `T1110.003` | 4625/4771 | | |
> | Kerberoasting | `T1558.003` | 4769 0x17 | | |
> | AS-REP Roasting | `T1558.004` | 4768 PreAuthType 0 | | |
> | Volcado LSASS | `T1003.001` | Sysmon 10 | | |
> | DCSync | `T1003.006` | 4662 | | |
> | Alta en Domain Admins | manual | 4728 | | |
>
> Después: activa las mitigaciones (gMSA para `svc_sql`, quitar `DONT_REQ_PREAUTH`, LSA Protection…) y comprueba que el ataque **ya no funciona**.

> 🧪 **Práctica 12.2 — BloodHound defensivo.** Instala **BloodHound CE** (Docker), recoge datos de tu laboratorio con SharpHound (o con el recolector de AD de BloodHound CE) y ejecuta las consultas *Shortest paths to Domain Admins* y *Kerberoastable users*. Elimina cada camino encontrado y vuelve a recoger hasta que no quede ninguno desde «Domain Users».

## Resumen

- Los ataques a AD siguen un patrón: **reconocimiento → credenciales → movimiento lateral → privilegios de dominio → persistencia**.
- **Credenciales**: spraying, relay/coerción, LSASS, PtH/PtT, **Kerberoasting**, AS-REP Roasting.
- **Escalada**: delegaciones, **AD CS (ESC1/ESC8…)**, Shadow Credentials, ACL y GPO.
- **Dominio**: **DCSync**, NTDS.dit, **Golden/Silver/Diamond Tickets**; persistencia en AdminSDHolder, SID History, DCShadow.
- Detección clave en DC: **4768, 4769, 4771, 4776, 4662, 5136, 4728/4732/4756, 4886/4887**, más Sysmon 10 en endpoints, MDI y **trampas**.
- Prevención clave: **tiering, LAPS, Credential Guard/LSA Protection, gMSA, firma SMB/LDAP, AD CS sano, revisión de ACL, Protected Users**.
- Recuperación: **krbtgt dos veces**, limpieza profunda o recuperación del bosque planificada.

## Autoevaluación

1. ¿Por qué el *password spraying* no suele bloquear cuentas?
2. ¿Qué evento y qué valor de campo apuntan a Kerberoasting?
3. ¿Qué combinación de ataques permite comprometer un dominio a partir de la coerción de un DC y AD CS Web Enrollment?
4. ¿Cómo detectarías un DCSync en los logs?
5. ¿Por qué hay que rotar krbtgt dos veces y no seguidas?
6. ¿Qué diferencia operativa hay entre un Golden y un Silver Ticket en lo que ve el DC?
7. Propón tres objetos trampa y qué ataque detecta cada uno.

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque prueba pocas contraseñas (una o dos) por cuenta, por debajo del umbral de bloqueo, repartidas entre muchas cuentas.
2. **4769** con `TicketEncryptionType = 0x17` (RC4), especialmente si un mismo usuario pide muchos SPN en poco tiempo.
3. Coerción (PetitPotam/PrinterBug) del DC → **NTLM relay** al endpoint HTTP de inscripción de AD CS (**ESC8**) → certificado de la cuenta de equipo del DC → autenticación como DC → **DCSync**.
4. Evento **4662** en el DC con los GUID de replicación (`1131f6aa…`, `1131f6ad…`, `89e95b76…`) y un sujeto que no es una cuenta de DC; tráfico DRSUAPI desde una IP que no es un DC.
5. Porque AD acepta la contraseña actual y la anterior de krbtgt; con un solo cambio, los tickets firmados con la clave robada siguen valiendo. No se hacen seguidas para no invalidar todos los TGT legítimos y romper servicios: se espera a la replicación y al tiempo de vida de los TGT.
6. El Golden Ticket es un TGT falso, pero el atacante pide luego tickets de servicio al DC (4769 sin 4768 previo). El Silver Ticket se presenta directamente al servicio, sin ninguna interacción con el DC.
7. Usuario con SPN falso → Kerberoasting; usuario sin preautenticación → AS-REP Roasting; cuenta administrativa cebo → cualquier intento de uso de credenciales robadas o fuerza bruta; fichero `contraseñas.xlsx` con auditoría → recolección/exfiltración.
</details>

## Referencias

- MITRE ATT&CK, tácticas *Credential Access* y *Lateral Movement*.
- SpecterOps, *Certified Pre-Owned* (AD CS) y documentación de BloodHound CE.
- Sean Metcalf, *ADSecurity.org* (Kerberos, DCSync, Golden Ticket, detección).
- Microsoft Learn, *Microsoft Defender for Identity – security alerts*; *AD Forest Recovery Guide*; *KRBTGT account maintenance*.
- Trimarc / Semperis / Orange Cyberdefense (GOAD), guías de defensa de AD.
- The DFIR Report (<https://thedfirreport.com>): informes reales de intrusiones con todas las fases y detecciones.
