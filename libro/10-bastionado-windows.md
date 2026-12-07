# Capítulo 10. Bastionado de Windows

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 12 horas · **Certificaciones relacionadas:** Security+, CySA+, MD-102, SC-200, AZ-800/801, GCWN (histórica), CISSP

## Lo que aprenderás

- Cómo aplicar **líneas base de seguridad** (Microsoft Security Baselines, CIS, CCN-STIC) con **GPO** e **Intune**.
- **Microsoft Defender Antivirus** bien configurado: protección en la nube, protección contra manipulaciones, **ASR**, **acceso controlado a carpetas**, **protección de red**.
- **Control de aplicaciones**: AppLocker y **App Control for Business (WDAC)**.
- Proteger las credenciales: **LAPS**, **Credential Guard**, **LSA Protection**, eliminación de NTLMv1/LM, **Protected Users**.
- **BitLocker**, **Secure Boot** y **VBS/HVCI**.
- Reducir la superficie: SMBv1, LLMNR/NBT-NS, macros, PowerShell v2, RDP, WinRM.
- **Firewall de Windows** con perfiles y reglas.
- Una **política de auditoría** completa y el reenvío centralizado de eventos (**WEF**).

> 📌 **Clave.** La mayoría de los ataques a Windows que verás en el capítulo 12 (robo de credenciales, movimiento lateral, ransomware) se vuelven **mucho más difíciles** con las medidas de este capítulo. Es probablemente el capítulo con mejor relación esfuerzo/beneficio del libro.

---

## 10.1 Herramientas para bastionar a escala

| Herramienta | Para qué | Dónde |
|---|---|---|
| **GPO** (*Group Policy Objects*) | Aplicar configuración a equipos y usuarios del dominio | Active Directory (`gpmc.msc`) |
| **Microsoft Intune** | Gestión de dispositivos en la nube (MDM): políticas, cumplimiento, apps | Equipos unidos a Entra ID / híbridos |
| **Microsoft Security Compliance Toolkit (SCT)** | **Líneas base oficiales** de Microsoft como GPO importables + **Policy Analyzer** para comparar | Descarga gratuita |
| **LGPO.exe** | Aplicar GPO a un equipo sin dominio | Incluido en SCT |
| **CIS Benchmarks** / **CIS Build Kits** | Bastionado detallado L1/L2 | CIS |
| **CCN-STIC 570/599/870…** y herramientas **CLARA** / **INES** | Bastionado conforme al ENS | CCN-CERT |
| **Hardening Kitty**, **PingCastle (para AD)** | Auditoría de configuración | Open source / gratuito |
| **DSC** (*Desired State Configuration*), **Ansible** | Configuración como código | |

```mermaid
flowchart LR
    A[Línea base Microsoft<br/>SCT] --> B[Ajustar con CIS / CCN-STIC<br/>+ excepciones de negocio]
    B --> C[Piloto en OU de pruebas]
    C --> D[Despliegue por fases<br/>GPO / Intune]
    D --> E[Medir cumplimiento<br/>Policy Analyzer, Intune, Wazuh SCA, Defender VM]
    E --> B
```

> 💡 **Buenas prácticas con GPO:** una GPO por función («Bastionado – Estaciones», «Auditoría – Servidores», «Defender – ASR»), nombres claros, vincularlas a OU (no a la raíz salvo lo común), **probar en una OU piloto**, y documentar. Comprueba lo que se aplica con `gpresult /h informe.html` y `rsop.msc`.

---

## 10.2 Cuentas locales y privilegios

### Nadie es administrador local en su día a día

El usuario que lee el correo y navega **no debe ser administrador**. Si lo es, cualquier malware que ejecute obtiene control total del equipo (y, con suerte para el atacante, credenciales para moverse).

- Quita a los usuarios del grupo local *Administradores* (GPO → *Grupos restringidos* o *Preferencias → Usuarios y grupos locales*, o Intune → *Account protection*).
- Para tareas que requieran elevar, usa soluciones de **EPM** (*Endpoint Privilege Management*: Intune EPM, BeyondTrust, CyberArk EPM…).
- Desactiva la cuenta **Administrator** integrada en estaciones (o renómbrala y gestiónala con LAPS).

### LAPS: una contraseña distinta para cada administrador local

Si todos los equipos tienen la **misma contraseña de administrador local**, comprometer uno es comprometer todos (*pass-the-hash* masivo). **Windows LAPS** (integrado en Windows desde abril de 2023) genera una contraseña **aleatoria, única y rotada** para la cuenta de administrador local de cada equipo y la guarda en **Active Directory** (cifrada) o en **Entra ID**.

```powershell
# En el DC: ampliar el esquema y dar permisos a los equipos de la OU para escribir su contraseña
PS C:\> Update-LapsADSchema
PS C:\> Set-LapsADComputerSelfPermission -Identity "OU=Equipos,DC=empresa,DC=local"
# GPO: Configuración del equipo > Plantillas administrativas > Sistema > LAPS
#   - Configurar el directorio de copia de seguridad de contraseñas: Active Directory
#   - Configuración de contraseña: complejidad alta, 20+ caracteres, 30 días
#   - Habilitar cifrado de contraseñas
#   - Acciones tras la autenticación: restablecer contraseña y cerrar sesión (tras usarla)
# Consultar la contraseña de un equipo (solo quien tenga permiso de lectura):
PS C:\> Get-LapsADPassword -Identity WS01 -AsPlainText
```

> 🔍 **Detección.** Audita quién **lee** contraseñas LAPS (evento 4662 sobre el atributo `msLAPS-Password` / `msLAPS-EncryptedPassword`) y restringe ese permiso a un grupo pequeño.

### Asignación de derechos de usuario

En *Configuración de seguridad → Directivas locales → Asignación de derechos de usuario*, limita:

| Derecho | Recomendación |
|---|---|
| *Permitir inicio de sesión a través de Servicios de Escritorio remoto* | Solo grupos concretos (no «Usuarios») |
| *Denegar el acceso desde la red* / *Denegar inicio de sesión por RDP* | Incluir **cuentas locales** (SID «Cuenta local y miembro del grupo Administradores») para bloquear el movimiento lateral con cuentas locales |
| *Depurar programas* (`SeDebugPrivilege`) | Nadie o solo Administradores (vacío en servidores si es posible) |
| *Actuar como parte del sistema operativo* | Nadie |
| *Cargar y descargar controladores* | Solo Administradores |

---

## 10.3 Microsoft Defender Antivirus bien configurado

Defender viene incluido en Windows y, bien configurado, está entre los mejores antivirus del mercado. Las claves:

| Configuración | Recomendación | Por qué |
|---|---|---|
| Protección en tiempo real | Activada | |
| **Protección en la nube** (MAPS) | Activada, nivel **Alto** o superior, *bloquear a primera vista* | Detecciones en segundos con aprendizaje automático en la nube |
| Envío de muestras | Envío automático de muestras seguras | |
| **Protección contra alteraciones** (*Tamper Protection*) | **Activada** (gestionada desde Intune/Defender for Endpoint) | Impide que el malware (o un atacante con admin) desactive Defender |
| Protección de **PUA** (aplicaciones potencialmente no deseadas) | Bloquear | |
| **Protección de red** | Bloquear | Bloquea conexiones a dominios/IPs maliciosos desde cualquier proceso |
| **Acceso controlado a carpetas** (*Controlled Folder Access*) | Activado (al menos en modo auditoría) | Solo aplicaciones de confianza pueden modificar Documentos, Escritorio… → **anti-ransomware** |
| Exclusiones | **Mínimas y revisadas** | Los atacantes añaden exclusiones (`Add-MpPreference -ExclusionPath C:\`) para esconderse |
| EDR en modo bloqueo | Activado (con Defender for Endpoint) | El EDR bloquea aunque haya otro antivirus |

```powershell
PS C:\> Get-MpComputerStatus | Select AMRunningMode,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureAge
PS C:\> Get-MpPreference | Select MAPSReporting,CloudBlockLevel,EnableNetworkProtection,EnableControlledFolderAccess,PUAProtection
PS C:\> Get-MpPreference | Select -Expand ExclusionPath     # ¿exclusiones sospechosas?
PS C:\> Update-MpSignature; Start-MpScan -ScanType QuickScan
```

> 🔍 **Detección.** Vigila los eventos de Defender **5001** (tiempo real desactivado), **5007** (configuración cambiada — p. ej., nuevas exclusiones), **1116/1117** (detección/acción) y **1121/1122** (bloqueos/auditorías ASR).

### Reglas de reducción de la superficie de ataque (ASR)

Las **reglas ASR** bloquean **comportamientos** típicos del malware. Son de las medidas más eficaces que existen contra phishing con adjuntos y ransomware. Se configuran por GUID con GPO, Intune o PowerShell, en modo **Auditoría** (1 → solo registra), **Bloqueo** (2 → bloquea) o **Advertencia** (6).

| Regla ASR | GUID | Recomendación |
|---|---|---|
| Bloquear que las aplicaciones de Office creen procesos secundarios | `d4f940ab-401b-4efc-aadc-ad5f3c50688a` | Bloquear |
| Bloquear que Office cree contenido ejecutable | `3b576869-a4ec-4529-8536-b80a7769e899` | Bloquear |
| Bloquear que Office inyecte código en otros procesos | `75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84` | Bloquear |
| Bloquear contenido ejecutable del cliente de correo y webmail | `be9ba2d9-53ea-4cdc-84e5-9b1eeee46550` | Bloquear |
| Bloquear el robo de credenciales del subsistema de autoridad de seguridad local (**lsass.exe**) | `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2` | Bloquear |
| Bloquear la ejecución de scripts potencialmente ofuscados | `5beb7efe-fd9a-4556-801d-275e5ffc04cc` | Bloquear |
| Bloquear que JavaScript o VBScript inicien contenido ejecutable descargado | `d3e037e1-3eb8-44c8-a917-57927947596d` | Bloquear |
| Bloquear llamadas a la API Win32 desde macros de Office | `92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b` | Bloquear |
| Bloquear la creación de procesos desde comandos PSExec y WMI | `d1e49aac-8f56-4280-b9ba-993a6d77406c` | Auditar primero (puede afectar a herramientas de gestión) |
| Bloquear procesos sin firmar y no confiables que se ejecutan desde USB | `b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4` | Bloquear |
| Usar protección avanzada contra ransomware | `c1db55ab-c21a-4637-bb3f-a12568109d35` | Bloquear |
| Bloquear el abuso de controladores firmados vulnerables | `56a863a9-875e-4185-98a7-b882c64b5ce5` | Bloquear |
| Bloquear la persistencia mediante suscripción de eventos WMI | `e6db77e5-3df2-4cf1-b95a-636979351e5b` | Bloquear |
| Bloquear la ejecución de ficheros ejecutables salvo que cumplan criterios de prevalencia, antigüedad o lista de confianza | `01443614-cd74-433a-b99e-2ecdc07bfc25` | Auditar y valorar |
| Bloquear que Adobe Reader cree procesos secundarios | `7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c` | Bloquear |
| Bloquear la creación de procesos secundarios por aplicaciones de comunicación de Office (Outlook) | `26190899-1602-49e8-8b27-eb1d0a1ce869` | Bloquear |

```powershell
# Activar una regla en modo bloqueo
PS C:\> Add-MpPreference -AttackSurfaceReductionRules_Ids d4f940ab-401b-4efc-aadc-ad5f3c50688a -AttackSurfaceReductionRules_Actions Enabled
# Activar en modo auditoría
PS C:\> Add-MpPreference -AttackSurfaceReductionRules_Ids d1e49aac-8f56-4280-b9ba-993a6d77406c -AttackSurfaceReductionRules_Actions AuditMode
# Ver estado
PS C:\> $p = Get-MpPreference; 0..($p.AttackSurfaceReductionRules_Ids.Count-1) | % { "$($p.AttackSurfaceReductionRules_Ids[$_]) = $($p.AttackSurfaceReductionRules_Actions[$_])" }
```

> ⚠️ **Despliegue responsable.** Activa las reglas primero en **auditoría** durante 2–4 semanas, revisa los eventos 1122 (habría bloqueado) para encontrar aplicaciones legítimas afectadas, crea las exclusiones mínimas y pasa a **bloqueo**. Comprueba siempre la lista y los GUID vigentes en la documentación de Microsoft.

> 🧪 **Práctica 10.1.** En WS01, activa la regla «Office no crea procesos secundarios» en modo bloqueo. Crea un documento con una macro que ejecute `Shell("cmd.exe /c calc")` y ábrelo. Observa la notificación y el evento **1121** en *Microsoft-Windows-Windows Defender/Operational*. Compáralo con el resultado sin la regla.

---

## 10.4 Control de aplicaciones: solo se ejecuta lo autorizado

El **control de aplicaciones** (lista de permitidos, *allowlisting*) invierte el modelo: en vez de intentar reconocer lo malo, **solo se permite lo bueno**. Está entre las medidas más eficaces que existen (es uno de los «*Essential Eight*» del ASD australiano), pero requiere planificación.

| | **AppLocker** | **App Control for Business** (antes **WDAC**) |
|---|---|---|
| Antigüedad | Windows 7 | Windows 10+ |
| Reglas por | Ruta, editor (firma), hash | Firma, hash, ruta, **reputación (ISG)**, instaladores gestionados |
| Ámbito | Por usuario/grupo | Por equipo (incluye drivers y modo kernel) |
| Robustez | Más fácil de evadir; servicio `AppIDSvc` | **Más robusto** (puede protegerse con VBS); Microsoft lo recomienda |
| Efecto en PowerShell | Activa *Constrained Language Mode* | Activa *Constrained Language Mode* |

Estrategia práctica:

1. Empieza en **modo auditoría** (eventos `CodeIntegrity` 3076 / AppLocker 8003).
2. Permite todo lo firmado por **Microsoft** y por los **editores** de tu software corporativo, y lo instalado por tu herramienta de gestión (*managed installer*: Intune, ConfigMgr).
3. **Bloquea la ejecución desde carpetas de usuario** escribibles (`%APPDATA%`, `%TEMP%`, `Downloads`, `C:\Users\Public`), que es donde aterriza el malware.
4. Aplica la **lista de bloqueo de drivers vulnerables** de Microsoft y las **reglas de bloqueo recomendadas** (LOLBins que no necesites: `mshta.exe`, `wmic.exe`, `cscript.exe`…).
5. Pasa a **modo forzado** por grupos de equipos.

```powershell
# AppLocker: generar reglas por defecto y ver el estado
PS C:\> Get-AppLockerPolicy -Effective -Xml > applocker-actual.xml
PS C:\> Get-AppLockerFileInformation -Directory C:\Users\Public -Recurse | Test-AppLockerPolicy -PolicyObject (Get-AppLockerPolicy -Effective)
# App Control: crear una política base a partir de la plantilla "AllowMicrosoft" (en modo auditoría)
PS C:\> Copy-Item "$env:windir\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml" .\Base.xml
PS C:\> Set-RuleOption -FilePath .\Base.xml -Option 3      # 3 = Audit Mode
PS C:\> ConvertFrom-CIPolicy -XmlFilePath .\Base.xml -BinaryFilePath .\Base.cip
```

> 💡 El **App Control Wizard** de Microsoft simplifica mucho la creación de políticas.

---

## 10.5 Proteger las credenciales

En el capítulo 12 verás que el robo de credenciales (volcado de LSASS, pass-the-hash, Kerberoasting) es el corazón de casi todas las intrusiones en Windows. Estas medidas lo dificultan enormemente:

### LSA Protection (RunAsPPL)

Hace que **lsass.exe** se ejecute como **proceso protegido**: ni un administrador puede leer su memoria con herramientas normales (como Mimikatz o ProcDump) sin un driver firmado especial.

```powershell
PS C:\> New-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RunAsPPL -Value 1 -PropertyType DWord -Force
# En Windows 11 22H2+ está activado por defecto en instalaciones nuevas compatibles.
# Comprobar tras reiniciar: evento 12 en System (LSASS iniciado como proceso protegido)
```

### Credential Guard

Usa la **seguridad basada en virtualización (VBS)**: los secretos (hashes NTLM, tickets Kerberos) se guardan en un proceso aislado (`LSAIso.exe`) dentro de un contenedor protegido por el hipervisor. Aunque el atacante tenga privilegios de kernel en Windows, **no puede leerlos**. Activado por defecto en Windows 11 22H2+ Enterprise/Education en equipos compatibles.

```powershell
PS C:\> (Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard).SecurityServicesRunning
# 1 = Credential Guard en ejecución, 2 = HVCI (integridad de memoria) en ejecución
```

> ⚠️ Credential Guard **no protege** contra todo: no impide el *keylogging*, ni el abuso de credenciales mientras el usuario está conectado, ni Kerberoasting. Es una capa más.

### Eliminar protocolos y cachés débiles

| Medida | Dónde | Efecto |
|---|---|---|
| **No almacenar el hash LM** | GPO *Seguridad de red: no almacenar valor de hash de LAN Manager* | Elimina el hash LM (rompible en segundos) |
| **Solo NTLMv2, rechazar LM y NTLM** | *Nivel de autenticación de LAN Manager* = 5 | Elimina NTLMv1 (crackeable trivialmente) |
| **Auditar y reducir NTLM** | *Restringir NTLM: auditar…* y luego bloquear por fases | NTLM permite *relay* y pass-the-hash; Microsoft está en proceso de retirarlo |
| **Desactivar WDigest** | `HKLM\...\SecurityProviders\WDigest\UseLogonCredential = 0` | Impide que la contraseña en **texto claro** se guarde en memoria (equipos antiguos) |
| **Limitar credenciales en caché** | *Inicio de sesión interactivo: número de inicios de sesión anteriores que se almacenan en caché* = 0–2 en servidores | Menos hashes que robar |
| **Grupo Protected Users** | Añadir **cuentas privilegiadas** | Sin NTLM, sin DES/RC4 en Kerberos, sin delegación, sin caché de credenciales, TGT de 4 horas |
| **RDP con Restricted Admin / Remote Credential Guard** | GPO | Las credenciales no se envían al servidor remoto al conectarse por RDP |
| **Firma SMB obligatoria** | GPO *Cliente/Servidor de red Microsoft: firmar digitalmente las comunicaciones (siempre)* | Impide **NTLM relay** por SMB (obligatoria por defecto en Windows 11 24H2 / Server 2025) |
| **Firma y channel binding LDAP** | En los DC | Impide relay a LDAP |

---

## 10.6 Plataforma: BitLocker, Secure Boot, VBS/HVCI

| Medida | Comprobación | Comentario |
|---|---|---|
| **Secure Boot** | `Confirm-SecureBootUEFI` → True | Requiere UEFI |
| **TPM 2.0** | `Get-Tpm` | Requisito de Windows 11 |
| **BitLocker** con TPM (+ PIN en portátiles de alto riesgo) | `manage-bde -status` | Cifrado XTS-AES 128/256; **copia de la clave de recuperación en AD/Entra ID** |
| **VBS + HVCI** (*Integridad de memoria*) | `msinfo32` → *Seguridad basada en virtualización* | Impide cargar drivers no firmados o vulnerables en el kernel |
| **Lista de bloqueo de drivers vulnerables** | Configuración de Seguridad de Windows | Mitiga BYOVD |
| **Kernel DMA Protection** | `msinfo32` | Contra ataques por Thunderbolt/PCIe |
| **Smart App Control** (Windows 11, consumo) | Seguridad de Windows | Bloquea apps no confiables (equipos personales) |

```powershell
# Activar BitLocker en C: con TPM y guardar la clave de recuperación en AD
PS C:\> Enable-BitLocker -MountPoint C: -EncryptionMethod XtsAes256 -TpmProtector -UsedSpaceOnly
PS C:\> Add-BitLockerKeyProtector -MountPoint C: -RecoveryPasswordProtector
PS C:\> $id = (Get-BitLockerVolume C:).KeyProtector | ? KeyProtectorType -eq RecoveryPassword
PS C:\> Backup-BitLockerKeyProtector -MountPoint C: -KeyProtectorId $id.KeyProtectorId
```

---

## 10.7 Reducir la superficie de ataque

| Elemento | Riesgo | Medida |
|---|---|---|
| **SMBv1** | WannaCry/NotPetya (EternalBlue) | `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol` (ya no viene instalado en versiones recientes) |
| **LLMNR** y **NBT-NS** | Envenenamiento de resolución de nombres (Responder) → robo de hashes NTLMv2 | GPO: *Desactivar resolución de nombres de multidifusión* = Habilitada; NetBIOS sobre TCP/IP desactivado por DHCP o en el adaptador |
| **mDNS** | Similar a LLMNR | Desactivar si no se usa |
| **WPAD** | Proxy falso | Desactivar autodetección de proxy o crear registro DNS `wpad` controlado |
| **IPv6 no gestionado** | mitm6 (DHCPv6 falso) | Gestionarlo o bloquear DHCPv6/RA no autorizados (RA Guard, firewall) — Microsoft desaconseja desactivar IPv6 por completo |
| **Macros de Office** | Malware en documentos | Microsoft ya **bloquea por defecto macros de Internet** (MOTW); por GPO: bloquear macros en ficheros de Internet, permitir solo **firmadas** por editores de confianza |
| **OLE / DDE / XLL / OneNote embebidos** | Vectores alternativos tras el bloqueo de macros | Bloquear complementos XLL no firmados, ficheros embebidos en OneNote, ASR |
| **Montaje automático de ISO/VHD** | Evasión de MOTW | Quitar la asociación de apertura con doble clic si no se usa |
| **PowerShell v2** | Evasión de registro/AMSI | `Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root` (eliminado en versiones recientes de Windows 11) |
| **Windows Script Host** (`.vbs`, `.js`) | Malware por adjunto | Cambiar la asociación de `.js`, `.vbs`, `.hta`, `.wsf` a Bloc de notas; o desactivar WSH |
| **RDP** | Fuerza bruta, BlueKeep | Solo si se necesita, con **NLA**, desde redes de administración/pasarela RD con MFA, nunca expuesto a Internet |
| **WinRM / PowerShell Remoting** | Movimiento lateral | Restringir a redes de administración mediante firewall; usar JEA |
| **Spooler de impresión** en DC y servidores | PrintNightmare, coerción de autenticación | `Stop-Service Spooler; Set-Service Spooler -StartupType Disabled` donde no se imprima |
| **Unidades USB** | Malware, exfiltración | Control de dispositivos (Defender/Intune): solo USB cifrados corporativos o solo lectura |
| **Autorun/Autoplay** | Ejecución automática | Desactivado |

---

## 10.8 Firewall de Windows (Windows Defender Firewall)

Tiene tres **perfiles**: **Dominio** (conectado a la red corporativa), **Privado** y **Público**. Recomendaciones:

- **Activado en los tres perfiles**, entrante **bloqueado** por defecto, saliente permitido (o restringido en servidores críticos).
- **No fusionar reglas locales** (*Apply local firewall rules: No*) en GPO: así un usuario/malware no puede abrir puertos localmente.
- **Bloquear el tráfico entre estaciones de trabajo** (SMB 445, RPC 135, WinRM 5985/5986, RDP 3389 **entre puestos de usuario**): un PC de contabilidad no tiene por qué hablar por SMB con otro PC de contabilidad. Esta medida sola **frena enormemente el movimiento lateral y la propagación del ransomware**.
- **Registro** de paquetes descartados y conexiones permitidas (`pfirewall.log`) para investigar.

```powershell
PS C:\> Get-NetFirewallProfile | Select Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogFileName, LogBlocked
PS C:\> Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -LogBlocked True -LogMaxSizeKilobytes 32767
# Permitir RDP SOLO desde la red de administración
PS C:\> New-NetFirewallRule -DisplayName "RDP desde ADMIN" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 10.10.99.0/24 -Action Allow
# Ver reglas de entrada habilitadas que permiten tráfico
PS C:\> Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | Select DisplayName, Profile | Sort DisplayName
```

---

## 10.9 Política de auditoría y registro

Sin buena auditoría no hay detección. Configura la **directiva de auditoría avanzada** (no la «básica»: si se mezclan, puede ignorarse la avanzada; activa *Forzar configuración de subcategorías de directiva de auditoría* ) vía GPO.

| Categoría → Subcategoría | Estaciones | Servidores | DC |
|---|---|---|---|
| Inicio de sesión de cuenta → *Validación de credenciales* | Éxito y error | Éxito y error | Éxito y error |
| Inicio de sesión de cuenta → *Servicio de autenticación Kerberos* / *Operaciones de vales de servicio Kerberos* | — | — | Éxito y error |
| Administración de cuentas → *Administración de cuentas de usuario*, *de grupos de seguridad*, *de cuentas de equipo* | Éxito | Éxito | Éxito y error |
| Seguimiento detallado → **Creación de procesos** | Éxito | Éxito | Éxito |
| Seguimiento detallado → *Actividad PNP* (USB) | Éxito | | |
| Acceso DS → *Acceso del servicio de directorio*, *Cambios del servicio de directorio* | — | — | Éxito y error |
| Inicio/cierre de sesión → *Inicio de sesión*, *Cierre*, *Bloqueo de cuenta*, *Inicio de sesión especial*, *Otros eventos* | Éxito y error | Éxito y error | Éxito y error |
| Acceso a objetos → *Recurso compartido de archivos detallado* | | Error (o éxito en servidores de ficheros sensibles) | |
| Acceso a objetos → *Otros eventos de objeto* (tareas programadas, 4698) | Éxito y error | Éxito y error | Éxito y error |
| Cambio de directivas → *Cambio de directiva de auditoría*, *de autenticación*, *de MPSSVC* | Éxito | Éxito | Éxito |
| Uso de privilegios → *Uso de privilegios confidenciales* | Error | Éxito y error | Éxito y error |
| Sistema → *Extensión del sistema de seguridad* (servicios, 4697), *Integridad del sistema* | Éxito y error | Éxito y error | Éxito y error |

Además:

- GPO *Incluir línea de comandos en eventos de creación de procesos* = **Habilitada** (4688 con la línea de comandos).
- **PowerShell**: *Script Block Logging*, *Module Logging* (`*`), y opcionalmente *Transcription* a una carpeta protegida.
- **Tamaño de los registros**: Security al menos 1–4 GB en DC/servidores (el valor por defecto de 20 MB se sobrescribe en minutos en un DC).
- **Sysmon** con una configuración mantenida.

```powershell
PS C:\> auditpol /get /category:*                # ver la auditoría efectiva
PS C:\> auditpol /set /subcategory:"Process Creation" /success:enable
PS C:\> wevtutil sl Security /ms:4294967296       # tamaño máximo del registro de Seguridad: 4 GB
```

### Reenvío de eventos de Windows (WEF)

**WEF** (*Windows Event Forwarding*) es una funcionalidad **nativa y gratuita** que envía eventos de todos los equipos a uno o varios servidores **colectores** (WEC), mediante suscripciones definidas por GPO. Desde el colector, un agente del SIEM los ingiere. Es la forma escalable de centralizar logs de Windows sin instalar agentes en todos los equipos (aunque hoy muchos usan directamente el agente del SIEM/EDR).

```mermaid
flowchart LR
    WS1[💻 Estaciones] -- WinRM 5985/5986 --> WEC[🗄️ Colector WEC<br/>suscripciones]
    SRV[🖥️ Servidores] -- WinRM --> WEC
    DC[🏛️ DC] -- WinRM --> WEC
    WEC --> AG[Agente SIEM<br/>Wazuh / Elastic / Splunk UF / AMA] --> SIEM[(SIEM)]
```

Recursos: las suscripciones de ejemplo de la NSA (*Event Forwarding Guidance*) y de Palantir (*windows-event-forwarding*).

---

## 10.10 Actualizaciones

- **Windows Update for Business** (Intune) o **WSUS/ConfigMgr**: anillos de despliegue (piloto → amplio) con plazos máximos (*deadlines*). Para vulnerabilidades explotadas activamente, el objetivo realista es **días**, no meses.
- **Hotpatch** (Windows Server 2022/2025 Azure Edition, Windows Server 2025 con Azure Arc, Windows 11 Enterprise 24H2): parches de seguridad **sin reinicio** en la mayoría de los meses.
- Actualiza también **drivers, firmware/BIOS** y **aplicaciones de terceros** (navegadores, lectores PDF, Java, 7-Zip…), que son vectores muy comunes.
- Equipos sin soporte (Windows 7, Server 2012/2012 R2 sin ESU, **Windows 10 desde el 14 de octubre de 2025**) requieren plan de migración o **ESU** y controles compensatorios (aislamiento).

---

## 10.11 Lista de comprobación del bastionado de Windows

| # | Control | Verificación rápida |
|---|---|---|
| 1 | Línea base de seguridad (Microsoft SCT / CIS / CCN) aplicada por GPO/Intune | Policy Analyzer, `gpresult` |
| 2 | Usuarios sin derechos de administrador local | `Get-LocalGroupMember Administrators` |
| 3 | **LAPS** desplegado | `Get-LapsADPassword` |
| 4 | Defender: nube alta, tamper protection, protección de red, PUA, CFA | `Get-MpComputerStatus`, `Get-MpPreference` |
| 5 | **Reglas ASR** en bloqueo | `Get-MpPreference` |
| 6 | Control de aplicaciones (App Control/AppLocker) al menos en auditoría | Eventos CodeIntegrity |
| 7 | **LSA Protection** y **Credential Guard** | `msinfo32`, evento 12 |
| 8 | Sin LM/NTLMv1; WDigest desactivado; NTLM auditado | GPO, registro |
| 9 | Cuentas privilegiadas en **Protected Users** | `Get-ADGroupMember "Protected Users"` |
| 10 | **BitLocker** + clave de recuperación custodiada | `manage-bde -status` |
| 11 | Secure Boot, TPM, **HVCI**, lista de drivers vulnerables | `Confirm-SecureBootUEFI`, `msinfo32` |
| 12 | SMBv1 fuera; **firma SMB**; LLMNR/NBT-NS desactivados | `Get-SmbServerConfiguration` |
| 13 | Macros de Internet bloqueadas; WSH/HTA controlados | GPO Office |
| 14 | PowerShell v2 eliminado; **Script Block Logging** | `Get-WindowsOptionalFeature` |
| 15 | Firewall en todos los perfiles; **sin SMB/RDP/WinRM entre estaciones** | `Get-NetFirewallProfile` |
| 16 | RDP solo desde red de administración, con NLA | Reglas de firewall |
| 17 | Spooler desactivado en DC/servidores sin impresión | `Get-Service Spooler` |
| 18 | Auditoría avanzada + 4688 con línea de comandos + Sysmon | `auditpol /get /category:*` |
| 19 | Registros con tamaño suficiente y reenvío a SIEM (agente o WEF) | `wevtutil gl Security` |
| 20 | Parches al día (SO, drivers, firmware, terceros) | Intune/WSUS, Defender Vulnerability Management |

## 10.12 Práctica integrada

> 🧪 **Práctica 10.2 — Línea base con Policy Analyzer.** Descarga el **Microsoft Security Compliance Toolkit**, importa la línea base de Windows 11 y Windows Server en el DC de tu laboratorio como GPO, y usa **Policy Analyzer** para compararla con la configuración efectiva de WS01. Documenta las 10 diferencias más relevantes.

> 🧪 **Práctica 10.3 — Antes y después.** Con Atomic Red Team en WS01, ejecuta y anota el resultado (¿bloqueado? ¿detectado? ¿sin rastro?) de:
> - `T1003.001` (volcado de LSASS con `comsvcs.dll`),
> - `T1059.001` (descarga con PowerShell),
> - `T1490` (borrado de instantáneas),
> - `T1218.005` (mshta).
>
> Aplica LSA Protection, ASR y App Control en auditoría, y repite. Construye una tabla con los resultados: es exactamente el tipo de evidencia que se presenta a un comité de seguridad.

## Resumen

- Bastiona **a escala** con GPO/Intune partiendo de líneas base oficiales (Microsoft SCT, CIS, CCN-STIC), con piloto y medición.
- **Nadie administrador local** en el día a día; **LAPS** para contraseñas únicas.
- **Defender** bien configurado (nube, tamper protection, protección de red, CFA) + **reglas ASR** = enorme reducción de riesgo.
- **Control de aplicaciones** (App Control/AppLocker) bloquea la ejecución desde carpetas de usuario.
- Credenciales: **LSA Protection**, **Credential Guard**, fuera LM/NTLMv1/WDigest, **Protected Users**, firma SMB/LDAP.
- Plataforma: **Secure Boot, TPM, BitLocker, HVCI**.
- Superficie: fuera SMBv1, LLMNR/NBT-NS, PowerShell v2, macros de Internet; firewall que **bloquea el tráfico entre estaciones**.
- **Auditoría avanzada** + Sysmon + PowerShell logging + **reenvío centralizado**.

## Autoevaluación

1. ¿Por qué LAPS frena el movimiento lateral?
2. ¿Qué regla ASR evitaría que una macro de Word lance PowerShell?
3. ¿Por qué se recomienda desplegar App Control en modo auditoría primero?
4. ¿Qué diferencia hay entre LSA Protection y Credential Guard?
5. ¿Qué ataque facilita LLMNR y cómo se mitiga?
6. ¿Por qué es tan eficaz bloquear SMB entre estaciones de trabajo?
7. ¿Qué evento te avisaría de que alguien ha añadido una exclusión a Defender?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque cada equipo tiene una contraseña de administrador local distinta: el hash robado en uno no sirve en los demás.
2. *Bloquear que las aplicaciones de Office creen procesos secundarios* (`d4f940ab-…`).
3. Para descubrir qué aplicaciones legítimas se bloquearían y crear reglas antes de afectar al negocio.
4. LSA Protection convierte lsass en proceso protegido (impide leer su memoria desde modo usuario); Credential Guard saca los secretos a un entorno aislado por virtualización (LSAIso), protegiéndolos incluso frente a código en el kernel de Windows.
5. Envenenamiento de nombres (Responder) que captura hashes NTLMv2 o permite relay; se mitiga desactivando LLMNR/NBT-NS (y mDNS), y exigiendo firma SMB/LDAP.
6. Porque el movimiento lateral y la propagación del ransomware usan SMB/RPC/WinRM entre equipos; las estaciones casi nunca necesitan hablar entre sí con esos protocolos.
7. El evento **5007** de Defender (cambio de configuración), junto con alertas del EDR por *tampering*.
</details>

## Referencias

- Microsoft, *Security Compliance Toolkit* y *Windows security baselines*.
- Microsoft Learn, *Attack surface reduction rules reference*; *Windows LAPS*; *Credential Guard*; *App Control for Business*.
- CIS Microsoft Windows 11 Enterprise / Windows Server Benchmarks.
- CCN-STIC 599AB23/599AB24 (Windows) y guías de la serie 500/800.
- NSA, *Windows Event Forwarding guidance*; Palantir, *windows-event-forwarding*.
- ASD (Australia), *Essential Eight*.
