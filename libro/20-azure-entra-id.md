# Capítulo 20. Azure y Microsoft Entra ID

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 18 horas · **Certificaciones relacionadas:** AZ-900, SC-900, **SC-300** (Identity and Access Administrator), **AZ-500** (Azure Security Engineer), **SC-200** (Security Operations Analyst), SC-100 (Cybersecurity Architect)

## Lo que aprenderás

- La jerarquía de Azure: **tenant, management groups, suscripciones, grupos de recursos**.
- **Microsoft Entra ID** (antes Azure AD): usuarios, grupos, **roles de Entra** frente a **roles de Azure RBAC**, aplicaciones y *service principals*, identidades gestionadas.
- **Acceso condicional**, MFA resistente a phishing, **PIM**, *Identity Protection*.
- Ataques a la identidad en la nube: **password spraying**, **AiTM**, robo de tokens, **consentimiento ilícito**, *device code phishing*, abuso de aplicaciones, sincronización híbrida.
- Seguridad de Azure: **Azure Policy**, red (NSG, Private Endpoints, Bastion), **Key Vault**, **Defender for Cloud**.
- Logs: **sign-in logs, audit logs, Activity Log**, y cómo consultarlos en **Microsoft Sentinel** con **KQL**.

> 💡 **Analogía.** Entra ID es la **oficina de acreditaciones** de un enorme recinto de congresos (Microsoft 365, Azure y miles de aplicaciones SaaS). Te da una **pulsera** (token) que abre las puertas que te correspondan. Si alguien te roba la pulsera, no necesita tu DNI ni tu contraseña: entra como si fueras tú hasta que la pulsera caduque o se anule. Por eso, en la nube de Microsoft, **proteger los tokens es tan importante como proteger las contraseñas**.

---

## 20.1 Jerarquía y conceptos

```mermaid
flowchart TB
    T["🏢 Tenant de Entra ID<br/>empresa.onmicrosoft.com<br/>(identidades, M365, apps)"] --> RMG["Root management group"]
    RMG --> MG1["MG Plataforma"]
    RMG --> MG2["MG Landing zones"]
    RMG --> MG3["MG Sandbox"]
    MG1 --> S1["Suscripción Identidad"]
    MG1 --> S2["Suscripción Gestión<br/>(Log Analytics, Sentinel)"]
    MG1 --> S3["Suscripción Conectividad<br/>(hub, Azure Firewall)"]
    MG2 --> S4["Suscripción App-Prod"]
    MG2 --> S5["Suscripción App-Dev"]
    S4 --> RG1["Grupo de recursos<br/>rg-web-prod"]
    RG1 --> R1["VM, App Service,<br/>SQL, Storage…"]
```

| Concepto | Equivale a | Nota |
|---|---|---|
| **Tenant** | El «directorio» de la organización | Una frontera de identidad; contiene usuarios y aplicaciones |
| **Management group** | OU de AWS | Aplicar políticas y RBAC a muchas suscripciones |
| **Suscripción** | Cuenta de AWS | Facturación y frontera de recursos |
| **Grupo de recursos** | Carpeta lógica | Ciclo de vida común |

> 📌 **Clave — dos sistemas de roles distintos.**
> - **Roles de Microsoft Entra** (Global Administrator, Privileged Role Administrator, Security Administrator, User Administrator, Application Administrator…) controlan el **directorio** y Microsoft 365.
> - **Roles de Azure RBAC** (Owner, Contributor, Reader, User Access Administrator…) controlan los **recursos de Azure** en un ámbito (MG, suscripción, RG, recurso).
>
> Un **Global Administrator** puede **elevar su acceso** para convertirse en *User Access Administrator* en la raíz de **todas** las suscripciones. Por eso Global Admin es **Tier 0** de toda la nube.

---

## 20.2 Identidades en Entra ID

| Tipo | Descripción | Riesgos |
|---|---|---|
| **Usuarios cloud** | Creados en Entra ID | Phishing, spraying |
| **Usuarios sincronizados** | Desde AD on-premises con **Entra Connect** / **Cloud Sync** (hash de contraseña, autenticación PTA o federación) | El servidor de sincronización es **Tier 0**: comprometerlo da acceso a la nube; y viceversa |
| **Invitados (B2B)** | Usuarios de otras organizaciones | Accesos olvidados, permisos de enumeración |
| **Aplicaciones** (*app registrations*) y **service principals** | Identidad de una aplicación, con **secretos o certificados** y **permisos de API** (Microsoft Graph) | Secretos filtrados, permisos excesivos (`Application.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`…) que permiten escalar a Global Admin |
| **Identidades gestionadas** | Identidad de un recurso de Azure sin secretos que gestionar | **Recomendadas**; aun así, revisa sus permisos |
| **Identidades de carga de trabajo federadas** | GitHub Actions, Kubernetes, otras nubes se autentican por **OIDC** sin secretos | Restringir el *subject* (repositorio, rama, entorno) |
| **Cuentas de emergencia** (*break-glass*) | 2 cuentas cloud-only con Global Admin, excluidas con cuidado de ciertas políticas | Credenciales FIDO2 guardadas físicamente, **alerta ante cualquier inicio de sesión** |

```powershell
# Microsoft Graph PowerShell: quién tiene roles privilegiados
PS C:\> Connect-MgGraph -Scopes "RoleManagement.Read.Directory","Directory.Read.All"
PS C:\> $rol = Get-MgDirectoryRole -Filter "displayName eq 'Global Administrator'"
PS C:\> Get-MgDirectoryRoleMember -DirectoryRoleId $rol.Id | ForEach-Object { Get-MgUser -UserId $_.Id } |
          Select-Object DisplayName, UserPrincipalName, AccountEnabled
# Aplicaciones con secretos y su caducidad
PS C:\> Get-MgApplication -All | Where-Object { $_.PasswordCredentials } |
          Select-Object DisplayName, @{n='Caduca';e={$_.PasswordCredentials.EndDateTime}}
```

> 🛡️ Desde 2024–2025 Microsoft exige **MFA obligatorio** para iniciar sesión en el portal de Azure, el centro de administración de Entra/Intune y, progresivamente, en la CLI, PowerShell y herramientas de IaC. No dependas solo de eso: aplica tus propias políticas.

---

## 20.3 Autenticación y acceso condicional

### Métodos de autenticación, de peor a mejor

| Método | Resistencia a phishing |
|---|---|
| Solo contraseña | ❌ |
| SMS / llamada de voz | ❌ (SIM swapping, AiTM) |
| Notificación push simple, OTP (TOTP) | ❌ ante AiTM (el proxy reenvía el código) |
| **Microsoft Authenticator con *number matching*** y contexto | ⚠️ Mejora frente a fatiga de MFA, no frente a AiTM |
| **Windows Hello for Business** | ✅ |
| **Passkeys / FIDO2** (llaves de seguridad, passkeys en Authenticator) | ✅ |
| **Autenticación basada en certificados** (CBA) | ✅ |

### Acceso condicional (*Conditional Access*)

Es el **motor de políticas Zero Trust** de Entra ID: **SI** (usuario/grupo, aplicación, ubicación, plataforma, riesgo, dispositivo…) **ENTONCES** (bloquear, exigir MFA, exigir **fuerza de autenticación** resistente a phishing, exigir dispositivo conforme o unido, limitar la sesión).

![Flujo de evaluación del acceso condicional](img/acceso-condicional.svg)

Conjunto mínimo de políticas recomendado:

| # | Política | Detalle |
|---|---|---|
| 1 | **Bloquear la autenticación heredada** | Protocolos sin MFA (POP, IMAP, SMTP AUTH, EWS básico…); hoy mayormente retirados por Microsoft, pero bloquéalos explícitamente |
| 2 | **MFA para todos los usuarios** | Excluyendo solo las cuentas *break-glass* |
| 3 | **Fuerza de autenticación resistente a phishing para administradores** | FIDO2 / WHfB / CBA para todos los roles privilegiados |
| 4 | **Dispositivo conforme (Intune) o unido a Entra híbrido** para acceder a datos corporativos | Impide el uso de tokens robados desde equipos del atacante |
| 5 | **Riesgo de inicio de sesión medio/alto → MFA**; **riesgo de usuario alto → cambio de contraseña seguro** | Requiere Entra ID P2 (*ID Protection*) |
| 6 | **Bloquear países/ubicaciones** no necesarios | Con cuidado (VPN de atacantes) |
| 7 | **Bloquear el flujo de *device code*** salvo para quien lo necesite | Contra *device code phishing* |
| 8 | **Proteger el registro de métodos de seguridad** | Exigir ubicación/dispositivo de confianza o *Temporary Access Pass* |
| 9 | **Frecuencia de inicio de sesión** y **sin sesiones persistentes** en dispositivos no gestionados | |
| 10 | **Token Protection** (vinculación del token al dispositivo) donde esté soportado | Contra robo de tokens |

> ⚠️ Usa el modo **«Solo informe»** (*report-only*) antes de activar una política y la herramienta **What If** para probarla. Una política mal configurada puede **bloquear a toda la empresa** (incluido a ti): por eso existen las cuentas *break-glass*, excluidas y vigiladas.

### PIM (*Privileged Identity Management*)

Con **PIM** nadie tiene roles privilegiados permanentes: son **elegibles** y se **activan** cuando se necesitan (**JIT**), por un tiempo limitado, con **MFA**, **justificación** y, para los más críticos, **aprobación**. Además, las **revisiones de acceso** periódicas eliminan privilegios que ya no se usan.

---

## 20.4 Ataques a la identidad en la nube de Microsoft

| Ataque | Cómo funciona | Detección | Defensa |
|---|---|---|---|
| **Password spraying** | Pocas contraseñas comunes contra muchos usuarios, despacio y desde muchas IPs | Muchos fallos `50126` repartidos entre usuarios desde IPs de hosting/proxys residenciales | MFA, contraseñas prohibidas, **Smart Lockout**, bloqueo de autenticación heredada |
| **Fatiga de MFA** | Bombardear con notificaciones hasta que el usuario acepta | Muchas solicitudes MFA denegadas (`500121`) y luego una aceptada | *Number matching*, métodos resistentes a phishing, informar al usuario |
| **AiTM (Adversary-in-the-Middle)** | Proxy inverso de phishing (Evilginx, kits como Tycoon 2FA) que retransmite el login real y **roba la cookie de sesión** tras el MFA | Inicio de sesión desde IP inusual poco después de otro legítimo; *Identity Protection*: «Anomalous token», «Attacker in the Middle» | **FIDO2/passkeys** (el dominio falso no coincide), dispositivo conforme, Token Protection, revocar sesiones |
| **Device code phishing** | El atacante inicia un flujo de *device code* y convence a la víctima de introducir el código en `microsoft.com/devicelogin` (página legítima) | Inicios con `authenticationProtocol = deviceCode` inusuales | Bloquear el flujo con acceso condicional |
| **Consentimiento ilícito** (*OAuth consent phishing*) | Una app maliciosa pide permisos (`Mail.Read`, `Files.ReadWrite.All`, `offline_access`) y el usuario «Acepta» | Auditoría: `Consent to application`; apps nuevas con permisos delicados | **Restringir el consentimiento de usuarios** (solo editores verificados y permisos de bajo riesgo), flujo de **solicitud de consentimiento a administradores** |
| **Abuso de aplicaciones/service principals** | Añadir credenciales a una app con permisos altos (persistencia, escalada) | Auditoría: `Add service principal credentials`, `Update application – Certificates and secrets management` | Revisar propietarios de apps, alertar de credenciales nuevas, mínimo privilegio en permisos de Graph |
| **Robo de tokens en el endpoint** | Infostealers roban cookies y *Primary Refresh Tokens* (PRT) | EDR, alertas de ID Protection | EDR, Token Protection, dispositivo conforme, Credential Guard |
| **Ataques a la sincronización híbrida** | Comprometer Entra Connect (credenciales de la cuenta de sincronización), o abusar de la **federación** (*Golden SAML*: robar el certificado de firma de AD FS) | Cambios de configuración de federación/dominios: `Set domain authentication`, `Set federation settings on domain` | Tratar Entra Connect y AD FS como Tier 0, migrar de AD FS a autenticación cloud, alertas |
| **Persistencia por dominios federados** | Añadir un dominio federado malicioso al tenant para emitir tokens de cualquier usuario | Auditoría: `Add unverified domain`, `Verify domain`, `Set federation settings` | Alertas sobre cambios de dominios |

> 📌 **Caso real.** En el ataque **Midnight Blizzard** contra Microsoft (2024), los atacantes hicieron **password spraying** contra una **cuenta de prueba heredada sin MFA**, desde la que comprometieron una **aplicación OAuth de prueba** con permisos elevados en el tenant corporativo, crearon apps nuevas y se concedieron acceso a buzones de directivos. Lecciones: **inventario de cuentas y apps «de prueba»**, MFA sin excepciones, **revisar permisos de aplicaciones** y alertar de cambios en ellas.

---

## 20.5 Seguridad de los recursos de Azure

| Área | Control | Detalle |
|---|---|---|
| **Gobierno** | **Azure Policy** + iniciativas (**Microsoft Cloud Security Benchmark**, CIS, ENS) | Efectos: `Deny` (impedir), `Audit`, `Modify`, `DeployIfNotExists` (por ejemplo, desplegar diagnósticos automáticamente) |
| | **Bloqueos de recursos** (`CanNotDelete`, `ReadOnly`) | Para recursos críticos (Log Analytics, Key Vault, copias) |
| **Red** | **NSG** y **ASG** (grupos de aplicaciones) | Denegar por defecto; nunca 3389/22 a Internet |
| | **Azure Firewall**, topologías *hub-and-spoke* / Virtual WAN | Inspección y control de salida |
| | **Private Endpoints** + desactivar acceso público de PaaS | Storage, SQL, Key Vault solo desde la red privada |
| | **Azure Bastion** y **JIT VM access** (Defender for Servers) | Acceso a VMs sin exponer puertos |
| **Datos** | **Key Vault** con **RBAC**, *soft delete* y **purge protection**; cifrado con claves del cliente | Separar quién administra el almacén de quién lee secretos |
| | **Storage**: desactivar acceso anónimo y **Shared Key** (usar Entra ID), SAS de corta duración, inmutabilidad | Las **SAS** de larga duración y con permisos amplios son las «claves de AWS» de Azure |
| **Identidades de recursos** | **Managed identities** en lugar de secretos | El IMDS de Azure (`169.254.169.254`) exige la cabecera `Metadata: true`, pero un SSRF que permita cabeceras podría robar tokens |
| **Postura y protección** | **Microsoft Defender for Cloud**: CSPM (puntuación segura, rutas de ataque) + planes **Defender for Servers, Storage, SQL, Containers, Key Vault, Resource Manager, App Service, APIs** | Alertas de amenazas para cada servicio |

```bash
# Azure CLI: revisar asignaciones de Owner en una suscripción
$ az role assignment list --role Owner --scope /subscriptions/<id> --query "[].{quien:principalName,tipo:principalType}" -o table
# NSG con reglas de entrada abiertas a Internet
$ az network nsg list --query "[].securityRules[?access=='Allow' && direction=='Inbound' && sourceAddressPrefix=='*'].{nsg:id,puerto:destinationPortRange}" -o table
# Cuentas de almacenamiento que permiten acceso público a blobs
$ az storage account list --query "[?allowBlobPublicAccess==\`true\`].name" -o tsv
```

---

## 20.6 Registro y detección con Sentinel y KQL

| Log | Contenido | Dónde |
|---|---|---|
| **SigninLogs** | Inicios de sesión interactivos de usuarios | Entra ID → configuración de diagnóstico |
| **AADNonInteractiveUserSignInLogs** | Renovaciones de tokens, clientes | Mucho volumen, imprescindible para detectar robo de tokens |
| **AADServicePrincipalSignInLogs**, **AADManagedIdentitySignInLogs** | Inicios de aplicaciones e identidades gestionadas | |
| **AuditLogs** | Cambios en el directorio: usuarios, grupos, roles, apps, políticas | |
| **AzureActivity** | Plano de control de Azure (crear/borrar/modificar recursos, RBAC) | Activity Log de cada suscripción |
| **Logs de recursos** (*diagnostic settings*) | Key Vault, Storage, NSG flow logs, Azure Firewall… | Por recurso (o con Azure Policy) |
| **Microsoft Defender XDR** | Alertas e incidentes unificados; tablas de *Advanced Hunting* | Conector |

**Microsoft Sentinel** es el SIEM/SOAR cloud de Microsoft, sobre un área de trabajo de **Log Analytics** (y cada vez más integrado en el **portal de Microsoft Defender**). Su lenguaje es **KQL** (*Kusto Query Language*), que verás a fondo en el capítulo 25.

### Consultas KQL esenciales

```kql
// 1) Password spraying: una IP con fallos contra muchos usuarios
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "50126"                       // usuario o contraseña incorrectos
| summarize UsuariosDistintos = dcount(UserPrincipalName), Intentos = count() by IPAddress, bin(TimeGenerated, 1h)
| where UsuariosDistintos > 15
| order by UsuariosDistintos desc
```

```kql
// 2) Fatiga de MFA: muchas denegaciones seguidas de un éxito
SigninLogs
| where TimeGenerated > ago(1d)
| summarize Denegadas = countif(ResultType == "500121"), Exitos = countif(ResultType == "0"),
            IPs = make_set(IPAddress) by UserPrincipalName, bin(TimeGenerated, 30m)
| where Denegadas >= 5 and Exitos >= 1
```

```kql
// 3) Asignación de roles privilegiados de Entra
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ("Add member to role", "Add eligible member to role in PIM completed (permanent)",
                          "Add member to role in PIM completed (permanent)")
| extend Rol = tostring(TargetResources[0].modifiedProperties[1].newValue),
         Objetivo = tostring(TargetResources[0].userPrincipalName),
         Actor = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, OperationName, Actor, Objetivo, Rol
```

```kql
// 4) Credenciales añadidas a aplicaciones / service principals (persistencia)
AuditLogs
| where OperationName has_any ("Add service principal credentials", "Update application – Certificates and secrets management")
| extend App = tostring(TargetResources[0].displayName), Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| project TimeGenerated, OperationName, App, Actor
```

```kql
// 5) Consentimiento a aplicaciones con permisos delicados
AuditLogs
| where OperationName == "Consent to application"
| extend App = tostring(TargetResources[0].displayName), Usuario = tostring(InitiatedBy.user.userPrincipalName),
         Permisos = tostring(TargetResources[0].modifiedProperties)
| where Permisos has_any ("Mail.Read", "Mail.ReadWrite", "Files.ReadWrite.All", "offline_access", "Directory.ReadWrite.All")
| project TimeGenerated, Usuario, App, Permisos
```

```kql
// 6) Cualquier inicio de sesión de las cuentas de emergencia
SigninLogs
| where UserPrincipalName in~ ("bg-emergencia1@empresa.onmicrosoft.com", "bg-emergencia2@empresa.onmicrosoft.com")
```

```kql
// 7) Azure: alguien se da Owner o cambia RBAC a nivel de suscripción
AzureActivity
| where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE" and ActivityStatusValue == "Success"
| project TimeGenerated, Caller, CallerIpAddress, _ResourceId, Properties
```

Códigos `ResultType` frecuentes en `SigninLogs`:

| Código | Significado |
|---|---|
| `0` | Éxito |
| `50126` | Usuario o contraseña no válidos |
| `50053` | Cuenta bloqueada (Smart Lockout) o IP maliciosa |
| `50057` | Cuenta deshabilitada |
| `50074` / `50076` | Se requiere MFA |
| `500121` | MFA no completada / denegada |
| `53003` | Bloqueado por acceso condicional |
| `530032` | Bloqueado por política de seguridad (p. ej., *Security defaults*) |

![Microsoft Sentinel investigando un incidente de identidad](capturas/gui-sentinel-incidente.png)

---

## 20.7 Responder a una cuenta comprometida en Entra ID

1. **Deshabilitar** la cuenta (si el negocio lo permite) o **restablecer la contraseña** (dos veces si hay sincronización on-premises y hay dudas).
2. **Revocar todas las sesiones y tokens de actualización**: `Revoke-MgUserSignInSession -UserId <upn>` (o «Revocar sesiones» en el portal). Con la **evaluación continua de acceso** (CAE), muchas apps lo aplican casi al instante.
3. **Revisar y eliminar** métodos MFA añadidos por el atacante.
4. Revisar **reglas de buzón** (reenvío, borrado), delegaciones, **apps con consentimiento**, dispositivos registrados (Entra ID e Intune).
5. Revisar los **logs** (sign-ins interactivos y no interactivos, audit, Unified Audit Log de M365, cap. 21) para determinar el alcance: ¿qué leyó, descargó o cambió?
6. Si la identidad es privilegiada: revisar **todos los cambios** en el tenant y en Azure durante la ventana de compromiso (nuevas apps, credenciales, roles, políticas de acceso condicional, dominios federados).
7. Marcar el usuario como **comprometido** en ID Protection (alimenta los modelos de riesgo).

```powershell
PS C:\> Connect-MgGraph -Scopes "User.ReadWrite.All","UserAuthenticationMethod.ReadWrite.All"
PS C:\> Update-MgUser -UserId agarcia@empresa.es -AccountEnabled:$false
PS C:\> Revoke-MgUserSignInSession -UserId agarcia@empresa.es
PS C:\> Get-MgUserAuthenticationMethod -UserId agarcia@empresa.es | Format-List Id, AdditionalProperties
```

## 20.8 Práctica integrada

> 🧪 **Práctica 20.1 — Tenant de desarrollo.** Si cumples los requisitos del **Microsoft 365 Developer Program**, obtén un tenant de pruebas (o usa una prueba de Microsoft 365 E5 / Entra ID P2). Configura:
> - Dos cuentas *break-glass* con FIDO2 y una alerta de Sentinel/Log Analytics para sus inicios.
> - Las políticas de acceso condicional de la tabla 20.3 en **solo informe**; revisa su impacto en el libro de trabajo *Conditional Access Insights*; actívalas.
> - **PIM** para Global Admin y Security Admin.
> - Restricción del **consentimiento de usuarios** y flujo de aprobación.
> - Envío de SigninLogs, AuditLogs y AzureActivity a un área de trabajo con **Sentinel** y las consultas 1–7.

> 🧪 **Práctica 20.2 — Detectar ataques simulados.** Desde una IP de laboratorio, simula un *password spraying* contra **tus propios usuarios de prueba** (con herramientas como MSOLSpray o simplemente intentos manuales), provoca una fatiga de MFA y consiente una aplicación de prueba registrada por ti con `Mail.Read`. Comprueba que tus consultas los detectan y documenta el tiempo de detección.

> 🧪 **Práctica 20.3 — Evaluación de postura.** Ejecuta **Maester** (marco de pruebas open source para Entra/M365), **ScubaGear** (CISA) o **Prowler** sobre tu tenant y prioriza los hallazgos.

## Resumen

- Azure: tenant → management groups → suscripciones → grupos de recursos. **Roles de Entra ≠ roles de Azure RBAC**; Global Admin es Tier 0.
- Identidades: usuarios, invitados, **apps/service principals** (cuidado con sus permisos y secretos), **identidades gestionadas**, *break-glass*.
- **Acceso condicional** + MFA **resistente a phishing** + dispositivo conforme + **PIM** + ID Protection.
- Ataques: **spraying, fatiga de MFA, AiTM, device code, consentimiento ilícito, abuso de apps, Golden SAML**.
- Azure: Policy, NSG/Firewall, **Private Endpoints**, Bastion/JIT, Key Vault, SAS cortas, **Defender for Cloud**.
- Logs: **SigninLogs (incluidos los no interactivos), AuditLogs, AzureActivity** → **Sentinel/KQL**.
- Respuesta: deshabilitar, **revocar sesiones**, limpiar MFA/reglas/apps, analizar alcance.

## Autoevaluación

1. ¿Qué diferencia hay entre un rol de Entra ID y un rol de Azure RBAC?
2. ¿Por qué un Global Administrator controla también Azure?
3. ¿Qué método de MFA resiste un ataque AiTM y por qué?
4. Escribe la idea de una política de acceso condicional contra el robo de tokens desde equipos del atacante.
5. ¿Qué evento del AuditLog indicaría persistencia mediante una aplicación?
6. ¿Qué códigos de `SigninLogs` usarías para detectar fatiga de MFA?
7. Tras un AiTM, ¿por qué es imprescindible revocar sesiones?

<details>
<summary><strong>Soluciones</strong></summary>

1. Los roles de Entra controlan el **directorio** (usuarios, apps, políticas, M365); los de Azure RBAC controlan los **recursos de Azure** en un ámbito concreto.
2. Porque puede **elevar su acceso** a *User Access Administrator* en la raíz de todas las suscripciones y asignarse cualquier rol.
3. **FIDO2/passkeys** (y WHfB, CBA): la credencial está ligada criptográficamente al **dominio legítimo**; el proxy del atacante tiene otro dominio, así que la autenticación no se completa para él.
4. Exigir **dispositivo conforme** (Intune) o unido a Entra híbrido para acceder a las aplicaciones corporativas (y, donde se soporte, **Token Protection**).
5. `Add service principal credentials` o `Update application – Certificates and secrets management` (y también `Consent to application`, `Add app role assignment to service principal`).
6. `500121` (MFA denegada/no completada) repetido, seguido de `0` (éxito).
7. Porque el atacante tiene la **cookie/token de sesión** válida: cambiar la contraseña no la invalida necesariamente; hay que revocar los tokens de actualización y las sesiones.
</details>

## Referencias

- Microsoft Learn: *Microsoft Entra ID documentation*, *Conditional Access deployment*, *Privileged Identity Management*.
- Microsoft, *Incident response playbooks* (password spray, phishing, app consent grant).
- Microsoft Cloud Security Benchmark; CIS Microsoft Azure Foundations Benchmark.
- CISA ScubaGear; Maester (<https://maester.dev>).
- AADInternals (Nestori Syynimaa) y blog de Dirk-jan Mollema: investigación de ataques a Entra ID.
- Guías de estudio SC-300, AZ-500 y SC-200.
