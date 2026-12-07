# Capítulo 21. Microsoft 365: Exchange Online, SharePoint, OneDrive y Teams

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 12 horas · **Certificaciones relacionadas:** MS-102 (Microsoft 365 Administrator), **SC-200**, **SC-401** (Information Security Administrator, sustituta de SC-400), MS-900

## Lo que aprenderás

- Los servicios de Microsoft 365 y sus **riesgos característicos**.
- **Exchange Online**: reglas de buzón, reenvíos, permisos de buzón, **Defender for Office 365**.
- **SharePoint Online y OneDrive**: modelo de permisos, **compartición externa**, enlaces «Cualquiera», sobrecompartición y su impacto en **Copilot**.
- **Teams**: acceso externo, invitados, phishing por Teams.
- **Microsoft Purview**: etiquetas de confidencialidad, **DLP**, retención, auditoría.
- El **Unified Audit Log** (UAL) y cómo investigar un **BEC** (*Business Email Compromise*).
- Herramientas de evaluación: **Secure Score**, ScubaGear, Maester, CIS M365 Benchmark.

> 💡 **Analogía.** Microsoft 365 es la **oficina entera de la empresa en la nube**: el correo es el buzón, SharePoint son los archivadores de cada departamento, OneDrive es el cajón personal de cada uno y Teams es la sala de reuniones y el pasillo. El problema típico no es que alguien rompa una cerradura: es que **alguien dejó el archivador abierto con un cartel de «pase usted»** (un enlace «Cualquiera con el enlace») o que el ladrón, con la pulsera de un empleado (token), se sienta en su mesa y **lee su correo durante semanas**.

---

## 21.1 Panorama de servicios y riesgos

| Servicio | Para qué | Riesgos principales |
|---|---|---|
| **Exchange Online** | Correo, calendario | Phishing, **BEC**, reglas de reenvío, acceso de apps OAuth al correo, permisos *FullAccess* |
| **SharePoint Online** | Sitios de equipo y comunicación, documentos | **Sobrecompartición**, enlaces anónimos, sitios sin propietario, permisos heredados rotos |
| **OneDrive** | Archivos personales | Compartición externa, exfiltración al salir de la empresa, ransomware que cifra los ficheros sincronizados |
| **Teams** | Chat, reuniones, canales | Phishing desde inquilinos externos, invitados olvidados, apps de terceros, datos sensibles en chats |
| **Power Platform** (Power Automate, Power Apps, Copilot Studio) | Automatizaciones *low-code* | **Exfiltración** mediante flujos hacia servicios externos, conectores sin control, agentes de IA expuestos |
| **Microsoft 365 Copilot** | Asistente de IA sobre los datos del usuario | Muestra **todo lo que el usuario ya puede ver**: amplifica la sobrecompartición (cap. 23) |

---

## 21.2 Exchange Online

### Reglas de buzón y reenvío: la firma del BEC

En un BEC, tras robar una cuenta, el atacante suele:

1. Crear una **regla de buzón** que mueve o borra correos con palabras como «factura», «pago», «transferencia», «IBAN», «hackeo», «phishing», o del proveedor objetivo, a carpetas poco visibles (*RSS Feeds*, *Conversation History*, *Archive*) para que la víctima no vea las respuestas.
2. Configurar un **reenvío** externo (por regla o con `ForwardingSmtpAddress`) para seguir leyendo aunque cambien la contraseña.
3. Leer la conversación con un proveedor y, en el momento justo, **pedir el cambio del número de cuenta** para un pago.

```powershell
PS C:\> Connect-ExchangeOnline
# Reglas de bandeja de entrada de un usuario (busca reenvíos, borrados, movimientos a carpetas raras)
PS C:\> Get-InboxRule -Mailbox agarcia@empresa.es | Format-List Name, Enabled, From, SubjectOrBodyContainsWords, MoveToFolder, DeleteMessage, ForwardTo, RedirectTo, ForwardAsAttachmentTo
# Reenvíos configurados a nivel de buzón en toda la organización
PS C:\> Get-Mailbox -ResultSize Unlimited | Where-Object { $_.ForwardingSmtpAddress -or $_.ForwardingAddress } |
          Select-Object UserPrincipalName, ForwardingSmtpAddress, DeliverToMailboxAndForward
# Permisos de acceso completo concedidos a otros
PS C:\> Get-Mailbox -ResultSize Unlimited | Get-MailboxPermission | Where-Object { $_.AccessRights -match "FullAccess" -and -not $_.IsInherited -and $_.User -notlike "NT AUTHORITY*" }
```

![Regla de buzón maliciosa detectada con PowerShell](capturas/exo-reglas-buzon.svg)

> 🛡️ **Prevención.** Bloquea el **reenvío automático externo** en la política antispam de salida (valor por defecto «Automático – controlado por el sistema», que lo bloquea; asegúrate de que no se ha relajado) y permite excepciones solo a buzones concretos; alerta de reglas nuevas con palabras de pago o reenvíos; procedimientos de verificación por teléfono para cambios de IBAN.

### Microsoft Defender for Office 365

| Función | Qué hace |
|---|---|
| **Safe Attachments** | Detona adjuntos en un *sandbox* antes de entregarlos |
| **Safe Links** | Reescribe y comprueba las URL en el momento del clic (correo, Teams, Office) |
| **Anti-phishing** | Protección de suplantación de usuarios y dominios, inteligencia de buzón, *spoof intelligence* |
| **ZAP** (*Zero-hour Auto Purge*) | Retira correos ya entregados que después se descubren maliciosos |
| **Threat Explorer / Real-time detections** | Buscar y actuar sobre correos (purgar) |
| **Simulación de ataques** (P2) | Campañas de phishing simulado y formación |
| **AIR** (investigación y respuesta automatizadas) | *Playbooks* automáticos tras un reporte de usuario |
| **Políticas predefinidas Estándar/Estricta** | Configuración recomendada por Microsoft: **úsalas** |

---

## 21.3 SharePoint Online y OneDrive

### Modelo de permisos

```mermaid
flowchart TB
    T[Tenant: política de compartición<br/>la más restrictiva manda] --> S[Sitio: grupos Propietarios / Miembros / Visitantes<br/>+ grupo de Microsoft 365 o equipo de Teams]
    S --> B[Biblioteca de documentos]
    B --> C[Carpeta]
    C --> F[Fichero]
    F -.-> L1[🔗 Enlace: Cualquiera<br/>sin iniciar sesión]
    F -.-> L2[🔗 Enlace: Personas de la organización]
    F -.-> L3[🔗 Enlace: Personas específicas]
```

| Nivel de compartición externa | Significado |
|---|---|
| **Cualquiera** (*Anyone*) | Enlaces anónimos: quien tenga el enlace accede **sin identificarse** |
| **Invitados nuevos y existentes** | Hay que autenticarse (cuenta Microsoft o código de un solo uso) |
| **Solo invitados existentes** | Solo quien ya está en el directorio |
| **Solo personas de la organización** | Sin compartición externa |

> 📌 **Clave — configuración recomendada.**
> - Tenant: como máximo **«Invitados nuevos y existentes»**; si se permiten enlaces «Cualquiera», que **caduquen** (p. ej., 7–30 días) y sean de **solo lectura**.
> - **Tipo de enlace por defecto: «Personas específicas»** (no «Cualquiera» ni «Toda la organización»).
> - Restringir la compartición externa a **dominios permitidos** cuando sea posible.
> - Sitios sensibles (RR. HH., Dirección, I+D): **sin compartición externa** (configuración por sitio) y **etiqueta de confidencialidad de contenedor**.
> - **Caducidad del acceso de invitados** y revisiones de acceso.
> - Acceso condicional: en dispositivos no gestionados, **acceso solo web** (sin descarga) mediante **control de sesión**.

### La sobrecompartición y Copilot

**Copilot y los buscadores internos no saltan permisos**: muestran lo que **cada usuario ya puede ver**. Pero muchas organizaciones tienen años de **sobrecompartición** (sitios con «Todos excepto usuarios externos», enlaces «Toda la organización» a carpetas de nóminas…). Antes, nadie encontraba esos ficheros; con Copilot, basta preguntar «¿cuánto cobra mi jefe?».

Herramientas para reducirlo:

| Herramienta | Uso |
|---|---|
| **SharePoint Advanced Management** (informes de gobierno de acceso a datos, revisiones de acceso del propietario del sitio, **Restricted Content Discovery**, **Restricted Access Control**) | Detectar sitios sobrecompartidos y limitarlos |
| **Etiquetas de confidencialidad** con cifrado | El contenido etiquetado como «Altamente confidencial» solo lo abren los autorizados (Copilot respeta los derechos de uso) |
| **DSPM for AI** (Purview) | Visibilidad del uso de IA y datos sensibles en *prompts* |
| Informes de uso compartido (PowerShell, PnP) | Inventario de enlaces y permisos |

```powershell
# PnP PowerShell: sitios con compartición externa permitida
PS C:\> Connect-SPOService -Url https://empresa-admin.sharepoint.com
PS C:\> Get-SPOSite -Limit All | Where-Object { $_.SharingCapability -ne "Disabled" } |
          Select-Object Url, SharingCapability, Owner | Sort-Object SharingCapability
# Ajustes del tenant
PS C:\> Get-SPOTenant | Select-Object SharingCapability, DefaultSharingLinkType, RequireAnonymousLinksExpireInDays, ExternalUserExpirationRequired
PS C:\> Set-SPOTenant -DefaultSharingLinkType Direct -RequireAnonymousLinksExpireInDays 14 -FileAnonymousLinkType View
```

![Centro de administración de SharePoint: compartición externa](capturas/gui-sharepoint-comparticion.png)

### Ransomware y OneDrive

Si un equipo se cifra y OneDrive sincroniza, los ficheros cifrados **suben a la nube**. Defensas: **historial de versiones** (restaurar versiones anteriores) y **Restaurar OneDrive/biblioteca** a una fecha (hasta 30 días), papelera de reciclaje (93 días), detección de ransomware de Microsoft 365, **copias de seguridad de terceros o Microsoft 365 Backup** (la retención no es una copia de seguridad, cap. 34).

---

## 21.4 Teams

| Riesgo | Medida |
|---|---|
| **Phishing por Teams** desde inquilinos externos (campañas que se hacen pasar por «Soporte técnico» tras inundar de spam el buzón de la víctima, para que instale Quick Assist/AnyDesk) | **Acceso externo** limitado a **dominios permitidos**; bloquear chats de cuentas Teams no gestionadas; formación específica: «soporte técnico nunca te escribirá por Teams desde fuera» |
| Invitados con acceso a equipos sensibles | Etiquetas de contenedor (privacidad, acceso de invitados), revisiones de acceso, caducidad |
| Apps de terceros en Teams | Políticas de permisos de apps; aprobación |
| Reuniones con datos sensibles | Etiquetas de reunión (sin grabación, marca de agua, sala de espera) |
| Exfiltración por chat | DLP en Teams |

---

## 21.5 Microsoft Purview: protección de la información

| Función | Qué hace | Ejemplo |
|---|---|---|
| **Tipos de información confidencial** (SIT) | Detectan patrones: DNI/NIE español, IBAN, tarjetas, pasaportes, números de la Seguridad Social… | Clasificador «Spain DNI» |
| **Clasificadores entrenables** | IA que reconoce tipos de documento (contratos, currículos, código fuente…) | |
| **Etiquetas de confidencialidad** | Clasifican y protegen (cifrado, marcas, restricciones) documentos, correos, sitios, equipos y reuniones; viajan con el fichero | «Público», «Uso interno», «Confidencial», «Altamente confidencial – RR. HH.» |
| **DLP** | Detecta y bloquea el envío/compartición de datos sensibles en Exchange, SharePoint/OneDrive, Teams, **endpoints**, navegadores y aplicaciones de IA | Bloquear un correo externo con más de 10 DNI |
| **Retención y eliminación** | Conservar (cumplimiento legal) o borrar | Conservar correos 6 años |
| **eDiscovery** | Búsqueda y conservación para investigaciones y litigios | |
| **Insider Risk Management** | Detecta comportamientos de riesgo de empleados (por ejemplo, descargas masivas antes de marcharse) | |
| **Auditoría (Standard/Premium)** | Registro unificado de actividades | Ver 21.6 |

> 💡 **Consejo de implantación.** Empieza con **pocas etiquetas** (4–5) que la gente entienda, aplica etiquetado **por defecto** y **automático** para lo más sensible, y la DLP en **modo simulación** antes de bloquear. Un sistema de clasificación que nadie entiende no se usa.

---

## 21.6 El Unified Audit Log (UAL)

El **registro de auditoría unificado** recoge actividades de Exchange, SharePoint, OneDrive, Teams, Entra ID, Power Platform, Copilot… Es la **fuente principal** para investigar incidentes en M365. Retención: 180 días en Audit Standard (desde 2023–2024) y hasta 1 año o más con Audit Premium/complementos.

| Operación | Significado |
|---|---|
| `MailItemsAccessed` | Acceso a elementos del buzón (sincronización o enlace): **clave para saber qué correos leyó el atacante**. Disponible para todas las licencias desde 2024 tras el incidente de Storm-0558 |
| `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules` | Creación/modificación de reglas de buzón |
| `Set-Mailbox` (con `ForwardingSmtpAddress`) | Reenvío |
| `Add-MailboxPermission` | Delegaciones |
| `Send`, `SendAs`, `SendOnBehalf` | Envío de correos |
| `FileDownloaded`, `FileSyncDownloadedFull`, `FileAccessed` | Descargas/accesos en SharePoint/OneDrive |
| `AnonymousLinkCreated`, `SharingInvitationCreated`, `AddedToSecureLink` | Compartición |
| `FileDeleted`, `FileRecycled` masivos | Destrucción |
| `UserLoggedIn`, `UserLoginFailed` | Inicios de sesión (más detalle en Entra ID) |
| `Consent to application.` | Consentimiento OAuth |
| `CopilotInteraction` | Interacciones con Copilot |

```powershell
# Buscar en el UAL (Exchange Online PowerShell); para volúmenes grandes, usa la búsqueda de Purview o la Graph Audit Search API
PS C:\> Search-UnifiedAuditLog -StartDate 2026-12-07 -EndDate 2026-12-08 -UserIds agarcia@empresa.es `
          -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules,Set-Mailbox -ResultSize 5000 |
        Select-Object CreationDate, Operations, @{n='Detalle';e={($_.AuditData | ConvertFrom-Json).Parameters | ConvertTo-Json -Compress}}
```

En Sentinel/Defender XDR, el UAL llega como `OfficeActivity` y `CloudAppEvents`:

```kql
// Reglas de buzón sospechosas: mover a carpetas ocultas, borrar o reenviar
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend P = tostring(Parameters)
| where P has_any ("RSS", "Conversation History", "Archive", "DeleteMessage", "ForwardTo", "RedirectTo")
     or P has_any ("factura", "invoice", "pago", "payment", "IBAN", "transferencia", "phish", "hack")
| project TimeGenerated, UserId, ClientIP, Operation, P
```

```kql
// Descarga masiva de SharePoint/OneDrive por un usuario en una hora
OfficeActivity
| where TimeGenerated > ago(1d)
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull")
| summarize Ficheros = dcount(OfficeObjectId), Sitios = dcount(Site_Url) by UserId, ClientIP, bin(TimeGenerated, 1h)
| where Ficheros > 300
```

---

## 21.7 Investigar un BEC paso a paso

```mermaid
flowchart LR
    A[Aviso: un proveedor<br/>no recibió el pago] --> B[Identificar el buzón<br/>y la ventana temporal]
    B --> C[Entra ID: inicios de sesión<br/>IPs, países, dispositivos,<br/>no interactivos]
    C --> D[UAL: reglas, reenvíos,<br/>MailItemsAccessed, envíos]
    D --> E[Alcance: ¿otros buzones?<br/>¿correos enviados a clientes?<br/>¿apps OAuth?]
    E --> F[Contener: revocar sesiones,<br/>contraseña, MFA, quitar reglas<br/>y reenvíos, bloquear IPs]
    F --> G[Recuperar: contactar al banco<br/>de inmediato, avisar a afectados,<br/>notificar si procede]
```

1. **Tiempo**: en un fraude de transferencia, **llamar al banco en las primeras horas** puede permitir retener el dinero. Implica a Finanzas y Legal desde el minuto uno.
2. **Inicios de sesión**: busca IPs y ubicaciones nuevas, *user agents* raros (como `axios/1.x` o `python-requests`, frecuentes en kits de AiTM y herramientas de automatización), inicios **no interactivos** desde IPs del atacante (uso del token robado).
3. **UAL**: reglas, reenvíos, `MailItemsAccessed` (qué leyó), `Send` (qué envió y a quién), accesos a SharePoint/OneDrive.
4. **Alcance**: ¿el atacante envió phishing interno a otros empleados desde la cuenta? ¿Hay más cuentas con inicios desde las mismas IPs? ¿Consintió alguna aplicación?
5. **Contener y erradicar** (cap. 20.7) y **notificar**: si hay datos personales afectados, RGPD (72 h a la AEPD); si aplica, NIS2 (24 h alerta temprana).
6. **Herramientas útiles**: **Microsoft-Extractor-Suite** (Invictus IR) y **Microsoft-Analyzer-Suite** para extraer y analizar UAL, sign-ins y reglas de forma masiva; **Hawk**; los *playbooks* de Microsoft.

---

## 21.8 Evaluar la postura de M365

| Herramienta | Qué hace |
|---|---|
| **Microsoft Secure Score** | Puntuación y recomendaciones priorizadas en el portal de Defender |
| **CIS Microsoft 365 Foundations Benchmark** | Comprobaciones detalladas |
| **CISA ScubaGear** | Evalúa Entra ID, Exchange, Defender, SharePoint, Teams y Power Platform frente a las líneas base SCuBA de CISA; informe HTML |
| **Maester** | Pruebas automatizadas (Pester) para Entra/M365, ejecutables en CI |
| **Monkey365**, **Prowler (M365)** | Evaluaciones open source multiservicio |

```powershell
PS C:\> Install-Module ScubaGear -Scope CurrentUser
PS C:\> Initialize-SCuBA        # instala dependencias
PS C:\> Invoke-SCuBA -ProductNames aad,exo,defender,sharepoint,teams -OutPath C:\Informes\Scuba
```

## 21.9 Práctica integrada

> 🧪 **Práctica 21.1 — BEC simulado.** En tu tenant de laboratorio:
> 1. Con un usuario de prueba, crea una regla de buzón «maliciosa» (mover correos con «factura» a *RSS Feeds*) y un reenvío a una dirección externa tuya.
> 2. Desde otra sesión, crea un enlace «Cualquiera» a una carpeta y descarga 50 ficheros.
> 3. Investiga como si no supieras nada: encuentra todo en el UAL (Purview → Auditoría) y con las consultas KQL anteriores.
> 4. Escribe el informe del incidente con la línea temporal.

> 🧪 **Práctica 21.2 — Endurecer el tenant.** Ejecuta ScubaGear o Maester, aplica las políticas predefinidas **Estándar** de Defender for Office 365, ajusta la compartición de SharePoint (tipo de enlace por defecto, caducidad), bloquea el reenvío externo, limita el acceso externo de Teams y crea tres etiquetas de confidencialidad con una política DLP de DNI/IBAN en modo simulación. Vuelve a ejecutar la evaluación y compara.

## Resumen

- M365 = Exchange, SharePoint, OneDrive, Teams, Power Platform, Copilot; la mayoría de los incidentes vienen de **identidades comprometidas** y **sobrecompartición**.
- **BEC**: reglas de buzón ocultando respuestas, **reenvíos**, cambios de IBAN → bloquear reenvío externo, alertar de reglas, verificar pagos por otro canal.
- **Defender for Office 365**: Safe Links/Attachments, anti-phishing, ZAP, AIR; usa las políticas predefinidas.
- **SharePoint/OneDrive**: compartición externa limitada, enlace por defecto «Personas específicas», enlaces anónimos con caducidad; la **sobrecompartición es el mayor riesgo de Copilot**.
- **Teams**: acceso externo con lista de permitidos; cuidado con el falso soporte técnico.
- **Purview**: etiquetas, DLP, retención, auditoría. **UAL** (`MailItemsAccessed`, reglas, descargas) es la clave de la investigación.

## Autoevaluación

1. Nombra tres acciones típicas de un atacante tras comprometer un buzón para un BEC.
2. ¿Por qué el tipo de enlace por defecto en SharePoint es tan importante?
3. ¿Copilot puede mostrar a un usuario documentos que no tiene permiso para ver?
4. ¿Qué operación del UAL indica qué correos leyó el atacante?
5. ¿Qué es ZAP?
6. ¿Por qué la retención de Microsoft 365 no sustituye a una copia de seguridad?

<details>
<summary><strong>Soluciones</strong></summary>

1. Crear reglas que ocultan o borran respuestas, configurar reenvíos externos, leer conversaciones con proveedores y enviar correos solicitando cambios de cuenta bancaria (también registrar MFA o consentir apps para persistir).
2. Porque la mayoría de los usuarios acepta el valor por defecto: si es «Cualquiera», se generan enlaces anónimos sin querer.
3. No: Copilot respeta los permisos, pero **muestra todo lo que el usuario ya puede ver**, incluidos ficheros sobrecompartidos que nunca habría encontrado.
4. `MailItemsAccessed`.
5. *Zero-hour Auto Purge*: retira de los buzones correos ya entregados cuando posteriormente se determina que son maliciosos.
6. Porque protege frente al borrado según políticas, pero no ofrece una copia aislada e independiente para recuperar a un punto en el tiempo ante cifrado, borrados masivos maliciosos o errores de configuración; además, la recuperación granular y masiva es limitada.
</details>

## Referencias

- Microsoft Learn: *Microsoft 365 security documentation*, *Defender for Office 365*, *Microsoft Purview*.
- Microsoft, *Responding to a compromised email account* y playbooks de respuesta.
- CISA SCuBA (*Secure Cloud Business Applications*) y ScubaGear.
- CIS Microsoft 365 Foundations Benchmark.
- Invictus IR, *Microsoft-Extractor-Suite*.
- INCIBE, *Fraude del CEO y BEC: guía para empresas*.
