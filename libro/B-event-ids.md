# Apéndice B. Event IDs y fuentes de registro clave

## B.1 Windows: registro de seguridad (Security)

| ID | Evento | Por qué importa |
|---|---|---|
| **4624** | Inicio de sesión correcto | Tipo de logon (2 interactivo, 3 red, 4 batch, 5 servicio, 7 desbloqueo, 8 texto claro, 9 NewCredentials —*runas /netonly*, PtH—, 10 RDP, 11 en caché) |
| **4625** | Inicio de sesión fallido | Fuerza bruta, spraying; `Status/SubStatus` (0xC000006A contraseña incorrecta, 0xC0000064 usuario inexistente, 0xC0000234 bloqueado) |
| 4634 / 4647 | Cierre de sesión | Duración de sesiones |
| **4648** | Inicio con credenciales explícitas | `runas`, movimiento lateral |
| **4672** | Privilegios especiales asignados | Inicio de sesión de cuenta administrativa |
| **4688** | Creación de proceso | Con auditoría de línea de comandos activada |
| 4697 | Servicio instalado | Persistencia, PsExec |
| **4698** / 4699 / 4702 | Tarea programada creada / eliminada / modificada | Persistencia |
| **4720** | Cuenta de usuario creada | Persistencia |
| 4722 / 4725 / 4726 | Cuenta habilitada / deshabilitada / eliminada | |
| **4724** / 4723 | Restablecimiento / cambio de contraseña | |
| **4728 / 4732 / 4756** | Miembro añadido a grupo global / local / universal de seguridad | Escalada (Domain Admins, Administrators) |
| 4738 | Cuenta de usuario modificada | p. ej., `DoesNotRequirePreAuth` |
| **4740** | Cuenta bloqueada | Fuerza bruta |
| **4768** | TGT solicitado (Kerberos AS) | AS-REP roasting (`PreAuthType` 0), cifrado RC4 (0x17) |
| **4769** | Ticket de servicio solicitado (TGS) | **Kerberoasting** (cifrado 0x17, muchos SPN) |
| 4771 | Fallo de preautenticación Kerberos | Spraying sobre Kerberos |
| **4776** | Validación de credenciales NTLM | NTLM en el DC, spraying |
| 4662 | Operación sobre un objeto de AD | **DCSync** (GUID de replicación `1131f6aa…`, `1131f6ad…` desde no-DC) |
| 5136 | Objeto de servicio de directorio modificado | Cambios en GPO, ACL, AdminSDHolder |
| 4794 | Intento de establecer la contraseña DSRM | |
| **1102** | Registro de auditoría borrado | Antiforense |
| 4719 | Directiva de auditoría cambiada | Antiforense |
| 4657 | Valor del registro modificado | Con SACL configurada |
| 4663 | Acceso a objeto | Con SACL (ficheros sensibles) |
| 5140 / 5145 | Recurso compartido accedido / acceso detallado | `ADMIN$`, `C$`, movimiento lateral |
| 5156 | Conexión permitida por WFP | Muy voluminoso |
| 4964 | Grupos especiales asignados en inicio de sesión | Monitorizar cuentas críticas |

## B.2 Windows: otros registros

| Registro | ID | Evento |
|---|---|---|
| System | **7045** | Servicio nuevo instalado (PsExec, persistencia) |
| System | 7036 / 7040 | Servicio cambia de estado / de tipo de inicio |
| System | **104** | Registro de eventos borrado |
| System | 1074 | Apagado/reinicio iniciado |
| PowerShell/Operational | **4104** | *Script Block Logging*: código ejecutado (también desofuscado) |
| PowerShell/Operational | 4103 | *Module Logging* |
| Windows PowerShell | 400 / 600 | Inicio de motor (versión: detectar PowerShell v2) |
| TerminalServices-LocalSessionManager | 21 / 24 / 25 | Sesión RDP iniciada / desconectada / reconectada |
| TerminalServices-RemoteConnectionManager | 1149 | Autenticación de red RDP correcta |
| Microsoft-Windows-WinRM | 6 / 91 | Sesiones WinRM |
| Windows Defender/Operational | **1116 / 1117** | Malware detectado / acción tomada |
| Windows Defender/Operational | **5001 / 5007** | Protección en tiempo real desactivada / configuración cambiada |
| Windows Defender/Operational | 1121 / 1122 | Regla ASR bloqueada / auditada |
| TaskScheduler/Operational | 106 / 140 / 200 | Tarea registrada / actualizada / ejecutada |
| Bits-Client/Operational | 59 / 60 | Transferencias BITS (descargas) |
| DNS Client/Operational | 3008 | Consultas DNS (si se activa) |
| CodeIntegrity/Operational | 3076 / 3077 | App Control: auditado / bloqueado |
| AppLocker | 8003 / 8004 | Auditado / bloqueado |

## B.3 Sysmon

| ID | Evento | Uso típico |
|---|---|---|
| **1** | Creación de proceso (con hash, línea de comandos, padre) | Base de casi todas las detecciones |
| **3** | Conexión de red | C2, movimiento lateral |
| 5 | Proceso terminado | |
| 6 | Driver cargado | BYOVD |
| **7** | Imagen (DLL) cargada | *DLL sideloading* |
| **8** | CreateRemoteThread | Inyección |
| **10** | Acceso a proceso | **Volcado de LSASS** |
| **11** | Fichero creado | Descargas, ransomware |
| 12 / **13** / 14 | Registro: clave creada/borrada / valor establecido / renombrado | Persistencia (Run, servicios) |
| 15 | Flujo alternativo (ADS) creado | `Zone.Identifier`, ocultación |
| 17 / 18 | Tubería creada / conectada | Cobalt Strike, PsExec |
| 19 / 20 / 21 | Persistencia WMI | |
| **22** | Consulta DNS | C2, DGA |
| 23 / 26 | Fichero borrado (archivado / registrado) | Antiforense |
| 25 | Manipulación de proceso | *Process hollowing* |
| 27 / 28 | Bloqueo de ejecutable / borrado ilegítimo | (Sysmon 14+) |
| 29 | Ejecutable detectado | |
| 255 | Error de Sysmon | Manipulación del sensor |

## B.4 Linux

| Fuente | Qué buscar |
|---|---|
| `/var/log/auth.log` · `/var/log/secure` · `journalctl -u ssh` | `Accepted password/publickey`, `Failed password`, `Invalid user`, `sudo: … COMMAND=` , `useradd`, `usermod`, `passwd` |
| auditd (`/var/log/audit/audit.log`) | `type=EXECVE`, `type=USER_LOGIN`, `type=USER_AUTH`, `type=ADD_USER`, claves propias (`-k identidad`, `-k persistencia`) |
| `/var/log/syslog` · `journalctl` | Servicios, cron (`CRON[…]: (root) CMD`), kernel |
| `wtmp` / `btmp` / `lastlog` | `last`, `lastb`, `lastlog` |
| Servidores web (`access.log`, `error.log`) | Códigos 4xx/5xx en ráfaga, rutas de *webshell*, inyecciones (cap. 17) |
| `~/.bash_history` | Comandos (fácilmente borrable; no fiable por sí solo) |

## B.5 Nube y SaaS

| Plataforma | Fuente | Eventos clave |
|---|---|---|
| **AWS** | CloudTrail | `ConsoleLogin` (y `additionalEventData.MFAUsed`), `CreateAccessKey`, `CreateUser`, `AttachUserPolicy`/`PutUserPolicy`, `AssumeRole`, `StopLogging`/`DeleteTrail`, `PutBucketPolicy`/`PutBucketAcl`/`DeletePublicAccessBlock`, `AuthorizeSecurityGroupIngress`, `GetSecretValue`, `DisableKey`/`ScheduleKeyDeletion`, `RunInstances` en regiones inusuales |
| **AWS** | GuardDuty | `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration`, `Recon:*`, `CryptoCurrency:*`, `Stealth:IAMUser/CloudTrailLoggingDisabled` |
| **Entra ID** | SigninLogs / AuditLogs | `ResultType` (0 correcto; 50126 credenciales inválidas; 50053 bloqueada; 50074/50076 MFA requerido; 53003 bloqueado por acceso condicional), `RiskLevelDuringSignIn`; auditoría: «Add member to role», «Add service principal credentials», «Consent to application», «Update application – Certificates and secrets», «Set domain authentication» (federación) |
| **Microsoft 365** | Registro unificado de auditoría | `New-InboxRule`/`Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox` (reenvío), `MailItemsAccessed`, `FileDownloaded` masivo, `SharingSet`/`AnonymousLinkCreated`, `Add-MailboxPermission` |
| **Defender XDR** | Tablas avanzadas | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceLogonEvents`, `EmailEvents`, `IdentityLogonEvents`, `CloudAppEvents`, `AlertEvidence` |
| **GCP** | Cloud Audit Logs | `SetIamPolicy`, `CreateServiceAccountKey`, `storage.setIamPermissions`, cambios en *sinks* de logging |
| **Kubernetes** | Audit log | `create` en `pods/exec`, `secrets` `get/list`, `clusterrolebindings`, pods privilegiados o con `hostPath` |

## B.6 Red

| Fuente | Qué aporta |
|---|---|
| Cortafuegos (permitidos y denegados) | Escaneos, salidas inusuales, C2 |
| Proxy web | URL, categoría, usuario, *user-agent*, volumen |
| DNS (servidor y cliente) | Dominios nuevos, DGA, túneles (consultas largas TXT/NULL), `update-cdn-check.com` |
| Zeek (`conn`, `dns`, `http`, `ssl`, `files`, `x509`, `notice`) | Metadatos completos, JA3/JA4, *beaconing* |
| Suricata (`eve.json`) | Alertas por firma, metadatos |
| NetFlow/IPFIX, VPC Flow Logs, NSG Flow Logs | Quién habla con quién y cuánto |
| VPN y NAC | Accesos remotos, dispositivos |

> 📌 **Retención mínima recomendada:** 90 días «calientes» y 12 meses en archivo para los registros de seguridad (muchas investigaciones descubren el acceso inicial meses después). Comprueba también los requisitos legales y normativos de tu sector (ENS, PCI DSS: 12 meses con 3 disponibles inmediatamente; NIS2 y DORA según su normativa de desarrollo).
