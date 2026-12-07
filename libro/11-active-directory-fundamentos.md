# Capítulo 11. Active Directory: fundamentos

**Nivel:** 🟡 Intermedio · **Tiempo estimado:** 10 horas · **Certificaciones relacionadas:** AZ-800, Security+, CySA+, SC-200, GCIH, CRTP/CARTP (enfoque ofensivo, útil para entender), CISSP

## Lo que aprenderás

- Qué es **Active Directory Domain Services (AD DS)** y por qué es el «corazón» de la red corporativa (y el objetivo número uno de los atacantes).
- Bosques, dominios, árboles, **OU**, objetos, **grupos**, **confianzas**, **sitios** y **replicación**.
- Los **controladores de dominio**, el fichero **NTDS.dit** y los roles **FSMO**.
- **DNS** y **LDAP** en AD.
- Cómo funciona la autenticación: **NTLM** y **Kerberos** paso a paso.
- **GPO**: cómo se aplican y por qué son un arma de doble filo.
- **Permisos en AD (ACL)**, delegaciones y cuentas privilegiadas.
- El **modelo de niveles (tiering)** y la **Enterprise Access Model** de Microsoft.
- Herramientas para administrar y auditar AD con PowerShell.

> 💡 **Analogía.** Active Directory es el **departamento de recursos humanos + el servicio de seguridad + la centralita** de una empresa, todo en uno: sabe quién trabaja aquí (usuarios), en qué departamento (OU y grupos), qué llaves tiene cada uno (permisos), qué normas debe cumplir cada oficina (GPO) y emite los pases de acceso (Kerberos). Quien controla AD **controla toda la empresa**: por eso los atacantes van directos a por él.

---

## 11.1 Conceptos básicos

### Estructura lógica

```mermaid
flowchart TB
    subgraph BOSQUE["🌲 Bosque: empresa.local (límite de seguridad)"]
      direction TB
      subgraph D1["Dominio raíz: empresa.local"]
        OU1[📁 OU=Usuarios] --> U1[👤 agarcia]
        OU2[📁 OU=Equipos] --> C1[💻 WS01]
        OU3[📁 OU=Servidores]
        OU4[📁 OU=Grupos] --> G1[👥 GRP_Contabilidad]
      end
      subgraph D2["Dominio hijo: emea.empresa.local"]
        OU5[📁 OU=Usuarios]
      end
      D1 <-->|confianza bidireccional<br/>transitiva automática| D2
    end
    BOSQUE <-->|confianza de bosque| B2["🌲 Otro bosque:<br/>filial.com"]
```

| Concepto | Qué es | Comentario de seguridad |
|---|---|---|
| **Bosque** (*forest*) | El contenedor superior: uno o varios dominios que comparten **esquema** y **catálogo global** | **El bosque es el límite de seguridad real**, no el dominio. Un administrador de un dominio hijo puede llegar a comprometer todo el bosque |
| **Dominio** | Unidad administrativa y de replicación, con su propia base de datos de objetos | Nombre DNS (`empresa.local`) y NetBIOS (`EMPRESA`) |
| **Árbol** | Dominios con espacio de nombres contiguo (`empresa.local`, `emea.empresa.local`) | |
| **Unidad organizativa (OU)** | Carpeta para organizar objetos y **aplicar GPO** y **delegar** administración | No es un límite de seguridad por sí misma |
| **Objeto** | Usuario, equipo, grupo, GPO, contacto, impresora… | Cada uno con atributos y una **ACL** |
| **Esquema** | Define qué tipos de objetos y atributos existen | Cambiarlo es irreversible |
| **Catálogo global (GC)** | Copia parcial de todos los objetos del bosque para búsquedas | Puertos 3268/3269 |
| **Confianza** (*trust*) | Relación que permite autenticar usuarios de un dominio en otro | Dirección, transitividad, **filtrado de SID** |
| **Sitio** | Agrupación por ubicación física (subredes) para optimizar la replicación y el inicio de sesión | |

### Objetos y atributos importantes

| Atributo | Significado | Interés de seguridad |
|---|---|---|
| `sAMAccountName` | Nombre de inicio de sesión (`agarcia`) | |
| `userPrincipalName` | `agarcia@empresa.local` | |
| `objectSid` | SID del objeto | |
| `memberOf` / `member` | Pertenencia a grupos | |
| `userAccountControl` (UAC) | Banderas de la cuenta: deshabilitada, contraseña que no caduca, **no requiere preautenticación Kerberos**, **de confianza para delegación**… | Configuraciones peligrosas (cap. 12) |
| `servicePrincipalName` (SPN) | Servicios asociados a la cuenta | Cuentas de usuario con SPN → **Kerberoasting** |
| `adminCount` | `1` si la cuenta es o fue miembro de grupos protegidos | Cuentas privilegiadas (o que lo fueron) |
| `pwdLastSet`, `lastLogonTimestamp` | Último cambio de contraseña, último inicio de sesión (aprox.) | Cuentas inactivas, contraseñas antiguas |
| `msDS-AllowedToDelegateTo`, `msDS-AllowedToActOnBehalfOfOtherIdentity` | Delegación restringida y RBCD | Escaladas por delegación |
| `sIDHistory` | SID antiguos (migraciones) | Puede usarse como puerta trasera |
| `description` | Texto libre | ¡A veces contiene **contraseñas**! |

---

## 11.2 Controladores de dominio y NTDS.dit

Un **controlador de dominio (DC)** es un servidor Windows con el rol AD DS que almacena una copia de la base de datos del dominio y atiende autenticaciones. Debe haber **al menos dos** por dominio (redundancia). Se replican entre sí (**replicación multimaestro**).

La base de datos está en **`C:\Windows\NTDS\ntds.dit`** y contiene, entre otras cosas, los **hashes de las contraseñas de todos los usuarios** (cifrados con una clave que está en el registro `SYSTEM` del DC). Si un atacante obtiene `ntds.dit` + `SYSTEM`, tiene **todas las credenciales del dominio**.

> 📌 **Clave.** Los DC son **Tier 0**: activos de máxima criticidad. Cualquier cosa que pueda controlar un DC (sus administradores, sus copias de seguridad, el hipervisor en el que corren, el software de gestión instalado en ellos) también es Tier 0.

### Roles FSMO

Algunas operaciones solo puede hacerlas un DC concreto (*Flexible Single Master Operations*):

| Rol | Ámbito | Función |
|---|---|---|
| Maestro de esquema | Bosque | Cambios en el esquema |
| Maestro de nombres de dominio | Bosque | Añadir/quitar dominios |
| **Emulador de PDC** | Dominio | Hora de referencia del dominio, cambios de contraseña urgentes, bloqueos de cuenta, GPO por defecto |
| Maestro RID | Dominio | Asigna bloques de RID para nuevos SID |
| Maestro de infraestructura | Dominio | Referencias entre dominios |

```powershell
PS C:\> netdom query fsmo
PS C:\> Get-ADDomainController -Filter * | Select Name, IPv4Address, Site, IsGlobalCatalog, OperatingSystem
```

> ⚠️ **La hora importa.** Kerberos falla si hay más de **5 minutos** de diferencia entre cliente y DC. El emulador de PDC del dominio raíz debe sincronizar con una fuente NTP fiable; el resto siguen la jerarquía del dominio.

---

## 11.3 DNS y LDAP en Active Directory

**AD depende totalmente de DNS**: los clientes encuentran los DC consultando registros **SRV**:

```powershell
PS C:\> Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.empresa.local
PS C:\> nltest /dsgetdc:empresa.local
```

**LDAP** (*Lightweight Directory Access Protocol*, puertos 389/636, GC 3268/3269) es el protocolo para **consultar y modificar** el directorio. Los objetos se identifican por su **DN** (*Distinguished Name*): `CN=Ana Garcia,OU=Usuarios,DC=empresa,DC=local`.

> ⚠️ **Por defecto, cualquier usuario autenticado del dominio puede leer casi todo el directorio** vía LDAP: usuarios, grupos, equipos, SPN, ACL… Por eso, en cuanto un atacante obtiene **una sola cuenta** (aunque sea la de becario), puede mapear toda la empresa con herramientas como **BloodHound** o **AdFind**. La defensa no es ocultarlo (es difícil), sino que **no haya caminos de ataque** que descubrir y **detectar la enumeración masiva**.

---

## 11.4 Grupos

### Tipos y ámbitos

| Ámbito | Puede contener | Se usa para dar permisos en | Comentario |
|---|---|---|---|
| **Local de dominio** | Usuarios/grupos de cualquier dominio del bosque y de confianzas | Recursos de su dominio | Para asignar permisos a recursos |
| **Global** | Usuarios/grupos del mismo dominio | Cualquier dominio del bosque | Para agrupar personas (por departamento) |
| **Universal** | Usuarios/grupos de cualquier dominio del bosque | Cualquier dominio del bosque | Se replican en el catálogo global |

Estrategia clásica **AGDLP**: cuentas (**A**) → grupos **G**lobales (por función) → grupos **D**omain **L**ocal (por recurso) → **P**ermisos.

### Grupos privilegiados que debes vigilar SIEMPRE

| Grupo | RID / SID | Poder |
|---|---|---|
| **Enterprise Admins** | `-519` (dominio raíz) | Control de **todo el bosque** |
| **Domain Admins** | `-512` | Control total del dominio |
| **Schema Admins** | `-518` | Modificar el esquema |
| **Administrators** (integrado del dominio) | `S-1-5-32-544` | Control total de los DC |
| **Account Operators** | `S-1-5-32-548` | Crear/modificar la mayoría de cuentas → escalada |
| **Server Operators** | `S-1-5-32-549` | Administrar DC (servicios, inicio de sesión) → escalada |
| **Backup Operators** | `S-1-5-32-551` | Copiar cualquier fichero de los DC (incluido `ntds.dit`) → escalada |
| **Print Operators** | `S-1-5-32-550` | Cargar drivers en DC → escalada |
| **DnsAdmins** | variable | Cargar una DLL en el servicio DNS del DC (corregido parcialmente, pero sigue siendo sensible) |
| **Group Policy Creator Owners** | `-520` | Crear GPO |
| **Cert Publishers**, administradores de **AD CS** | | Emisión de certificados → escalada |
| **Key Admins / Enterprise Key Admins** | | Gestionar `msDS-KeyCredentialLink` (*Shadow Credentials*) |
| **Protected Users** | `-525` | (No otorga poder: **protege** a sus miembros) |

> 📌 **Clave — AdminSDHolder y SDProp.** Los grupos protegidos y sus miembros reciben cada 60 minutos la ACL del objeto `CN=AdminSDHolder,CN=System,DC=…` (proceso **SDProp**), y se les marca `adminCount=1`. Si un atacante modifica la ACL de **AdminSDHolder**, su permiso se propagará automáticamente a todos los administradores: es una técnica de persistencia clásica. Vigila los cambios en ese objeto (evento 5136).

```powershell
PS C:\> Get-ADGroupMember "Domain Admins" -Recursive | Select Name, SamAccountName
PS C:\> Get-ADUser -Filter {adminCount -eq 1} -Properties adminCount, memberOf | Select SamAccountName
```

---

## 11.5 Autenticación: NTLM

**NTLM** es el protocolo de autenticación antiguo de Windows, basado en **desafío-respuesta**. Se sigue usando cuando no se puede usar Kerberos (acceso por IP en vez de por nombre, equipos fuera del dominio, aplicaciones antiguas).

```mermaid
sequenceDiagram
    participant C as Cliente (agarcia)
    participant S as Servidor (SRV-FILE)
    participant DC as Controlador de dominio
    C->>S: 1. NEGOTIATE (quiero autenticarme)
    S->>C: 2. CHALLENGE (número aleatorio de 8 bytes)
    Note over C: Calcula la respuesta usando<br/>el HASH NT de su contraseña
    C->>S: 3. AUTHENTICATE (usuario + respuesta NTLMv2)
    S->>DC: 4. ¿Es válida esta respuesta? (Netlogon)
    DC-->>S: 5. Sí / No  (evento 4776 en el DC)
    S-->>C: Acceso concedido (4624, paquete NTLM)
```

Problemas de NTLM:

| Problema | Ataque | Mitigación |
|---|---|---|
| Basta el **hash NT** para autenticarse (no hace falta la contraseña) | **Pass-the-Hash** (T1550.002) | LAPS, Credential Guard, Protected Users, tiering |
| No autentica al servidor ni protege la sesión por defecto | **NTLM Relay** (reenviar la autenticación a otro servidor) | Firma SMB/LDAP, EPA/channel binding, deshabilitar NTLM |
| NTLMv1/LM débiles | Crackeo trivial | Nivel de autenticación LAN Manager = 5 |
| Respuestas NTLMv2 capturables (Responder) | Crackeo offline | Contraseñas largas, deshabilitar LLMNR/NBT-NS |

> 📌 Microsoft anunció la **retirada progresiva de NTLM** en favor de Kerberos (con nuevas funciones como *IAKerb* y *Local KDC*). La tarea del defensor hoy: **auditar el uso de NTLM** (eventos 8001–8004 en *Microsoft-Windows-NTLM/Operational*, 4776 y 4624 con paquete NTLM) y reducirlo por fases.

---

## 11.6 Autenticación: Kerberos paso a paso

**Kerberos** (nombre del perro de tres cabezas que guarda el Hades) es el protocolo de autenticación por defecto en AD. Se basa en **tickets** emitidos por un tercero de confianza, el **KDC** (*Key Distribution Center*), que vive en cada DC.

> 💡 **Analogía del parque de atracciones.**
> 1. En la **taquilla** (AS, *Authentication Service*) enseñas tu DNI y te dan una **pulsera** (el **TGT**, *Ticket Granting Ticket*) válida para todo el día (10 h por defecto).
> 2. Para cada atracción, vas a una **máquina expendedora** (TGS, *Ticket Granting Service*) y, mostrando tu pulsera, obtienes una **entrada concreta** para esa atracción (el **ticket de servicio**, TGS/ST).
> 3. En la **atracción** (el servidor) enseñas la entrada; el operario comprueba que es auténtica (está sellada con un sello que solo él y la taquilla conocen) y te deja pasar.
>
> Nunca vuelves a enseñar el DNI (tu contraseña) en cada atracción.

![Kerberos paso a paso](img/kerberos-flujo.svg)

```mermaid
sequenceDiagram
    participant U as 👤 Usuario (WS01)
    participant KDC as 🏛️ KDC en el DC<br/>(AS + TGS, cuenta krbtgt)
    participant S as 🖥️ Servicio<br/>(cifs/srv-file01)
    U->>KDC: 1. AS-REQ: soy agarcia + marca de tiempo cifrada<br/>con MI clave (preautenticación)
    KDC-->>U: 2. AS-REP: TGT (cifrado con la clave de krbtgt)<br/>+ clave de sesión     [evento 4768]
    U->>KDC: 3. TGS-REQ: presento el TGT, quiero cifs/srv-file01
    KDC-->>U: 4. TGS-REP: ticket de servicio cifrado con la clave<br/>de la CUENTA DEL SERVICIO   [evento 4769]
    U->>S: 5. AP-REQ: presento el ticket de servicio
    S-->>U: 6. (Opcional) AP-REP: autenticación mutua
    Note over S: El servicio descifra el ticket con su propia clave,<br/>lee el PAC (grupos del usuario) y decide el acceso
```

Piezas clave:

| Pieza | Qué es | Por qué importa para la seguridad |
|---|---|---|
| **krbtgt** | Cuenta especial cuyo hash cifra y firma **todos los TGT** | Si se roba su hash → **Golden Ticket**: TGT falsos para cualquier usuario durante años |
| **TGT** | «Pulsera» del usuario | Robo de TGT de la memoria → **Pass-the-Ticket** |
| **Ticket de servicio (ST/TGS)** | Cifrado con la clave de la **cuenta que ejecuta el servicio** | Si esa cuenta es de usuario con contraseña débil → **Kerberoasting** (crackeo offline). Si se roba el hash de la cuenta de servicio → **Silver Ticket** |
| **Preautenticación** | El usuario demuestra conocer su clave antes de recibir el TGT | Si se desactiva (`DONT_REQ_PREAUTH`) → **AS-REP Roasting** |
| **PAC** (*Privilege Attribute Certificate*) | Lista de grupos del usuario dentro del ticket, firmada | Ataques de manipulación del PAC (MS14-068, noPac) |
| **SPN** | Identificador del servicio (`MSSQLSvc/srv-sql01:1433`) | Permite localizar cuentas de servicio |
| **Tipos de cifrado** | AES256/AES128 (moderno), **RC4-HMAC** (antiguo, usa el hash NT), DES (obsoleto) | RC4 facilita el crackeo y el *overpass-the-hash*; Microsoft está retirando RC4 por defecto. En el 4769, `Ticket Encryption Type 0x17` = RC4 |
| **Delegación** | Permitir que un servicio actúe en nombre del usuario ante otro servicio | **Sin restricciones** = peligrosísima (cap. 12) |

> 🔍 **Detección.** Kerberos deja huella en los DC: **4768** (TGT), **4769** (ticket de servicio), **4771** (preautenticación fallida), **4770** (renovación). La mayoría de los ataques de Kerberos del capítulo 12 se detectan analizando estos eventos (tipos de cifrado, volúmenes anómalos, cuentas sin preautenticación, tickets de cuentas inexistentes…).

---

## 11.7 Directivas de grupo (GPO)

Una **GPO** es un conjunto de configuraciones que se aplica a equipos y/o usuarios de las OU (o sitios, o dominio) a las que se **vincula**. Se guardan en dos sitios: en el directorio (objeto `groupPolicyContainer`) y en la carpeta compartida **SYSVOL** (`\\empresa.local\SYSVOL\empresa.local\Policies\{GUID}`), que se replica entre los DC.

### Orden de aplicación: **LSDOU**

1. **L**ocal (política local del equipo)
2. **S**itio
3. **D**ominio
4. **OU** (de la más alta a la más profunda)

La **última en aplicarse gana** en caso de conflicto, salvo que una GPO superior esté marcada como **Exigida** (*Enforced*) o una OU tenga **Bloquear herencia**. El **filtrado de seguridad** (quién tiene permiso de «Aplicar directiva») y los **filtros WMI** permiten afinar.

```powershell
PS C:\> gpupdate /force
PS C:\> gpresult /r                    # resumen de GPO aplicadas
PS C:\> gpresult /h C:\gp.html /f      # informe completo
PS C:\> Get-GPO -All | Select DisplayName, ModificationTime | Sort ModificationTime -Descending
PS C:\> Get-GPOReport -Name "Bastionado - Estaciones" -ReportType Html -Path C:\gpo.html
```

### Por qué las GPO son un arma de doble filo

- Quien pueda **editar una GPO** vinculada a una OU con equipos puede **ejecutar código en todos esos equipos** (tareas programadas inmediatas, scripts de inicio, software). Es una técnica de despliegue de ransomware habitual (T1484.001).
- Las **Preferencias de directiva de grupo** antiguas permitían guardar contraseñas en SYSVOL cifradas con una clave **pública** de Microsoft (`cpassword`, MS14-025). Aún aparecen en auditorías:
  ```powershell
  PS C:\> findstr /S /I cpassword \\empresa.local\SYSVOL\*.xml
  ```
- Los scripts de inicio de sesión en SYSVOL a veces contienen **credenciales en claro**.

> 🔍 **Detección.** Cambios en GPO: evento **5136** (modificación de objeto de directorio) sobre `groupPolicyContainer`, y monitorización de cambios de ficheros en SYSVOL. Revisa quién tiene permisos de edición sobre cada GPO.

---

## 11.8 Permisos en AD (ACL) y delegación de administración

Cada objeto de AD tiene un **descriptor de seguridad** con una **DACL** (quién puede hacer qué) y una **SACL** (qué se audita). Permisos especialmente peligrosos si los tiene quien no debe:

| Permiso | Sobre | Permite |
|---|---|---|
| **GenericAll** | Usuario / grupo / equipo / GPO / dominio | Control total |
| **GenericWrite / WriteProperty** | Usuario | Cambiar atributos: añadir un SPN (→ Kerberoasting dirigido), `msDS-KeyCredentialLink` (Shadow Credentials), script de inicio |
| **WriteDacl** | Cualquiera | Modificar los permisos → darse control total |
| **WriteOwner** | Cualquiera | Tomar posesión → modificar permisos |
| **ForceChangePassword** (*User-Force-Change-Password*) | Usuario | Cambiar su contraseña sin saber la actual |
| **AddMember** / *Self* (*Self-Membership*) | Grupo | Añadirse a un grupo |
| **DS-Replication-Get-Changes** + **Get-Changes-All** | Dominio | **DCSync**: pedir a un DC los hashes de cualquier cuenta |
| **AllExtendedRights** | Usuario / dominio | Incluye cambiar contraseña, DCSync en el dominio… |
| Leer `ms-Mcs-AdmPwd` / `msLAPS-Password` | Equipo | Leer la contraseña LAPS |

Estos permisos se encadenan en **caminos de ataque** (*attack paths*): «el usuario A es miembro del grupo B, que tiene GenericWrite sobre el usuario C, que es administrador local del servidor D, donde hay una sesión de un Domain Admin». **BloodHound** (versión Community Edition, de SpecterOps) los representa como un grafo y es usado tanto por atacantes como por **defensores** para **eliminar esos caminos** antes de que nadie los aproveche (cap. 12).

### Delegación de la administración

Lo correcto es **delegar** tareas concretas (p. ej., «el grupo Soporte puede resetear contraseñas de usuarios de la OU Usuarios») con el *Asistente para delegación de control*, en lugar de hacer a todo el mundo Domain Admin. Y **revisar periódicamente** las delegaciones.

```powershell
# Quién tiene permisos sobre un objeto (ejemplo: la OU de usuarios)
PS C:\> (Get-Acl "AD:OU=Usuarios,DC=empresa,DC=local").Access |
          Where-Object { $_.IdentityReference -notmatch 'NT AUTHORITY|BUILTIN|Domain Admins|Enterprise Admins|SYSTEM' } |
          Select IdentityReference, ActiveDirectoryRights, ObjectType, IsInherited
```

---

## 11.9 El modelo de niveles (tiering) y el acceso privilegiado

Uno de los principios más importantes de la seguridad de AD: **las credenciales de alto privilegio nunca deben exponerse en equipos de menor nivel de confianza**.

![Modelo de niveles de Active Directory](img/ad-tiering.svg)

| Nivel | Contiene | Administrado desde |
|---|---|---|
| **Tier 0** | Lo que controla la identidad: **DC**, AD CS, AD FS, Entra Connect, servidores de gestión de identidades, sus backups, sus hipervisores, cuentas Domain/Enterprise Admins | **Solo** desde estaciones de acceso privilegiado (**PAW**) Tier 0 |
| **Tier 1** | Servidores y aplicaciones empresariales | Desde PAW/servidores de salto Tier 1, con cuentas Tier 1 |
| **Tier 2** | Estaciones de trabajo y dispositivos de usuario | Con cuentas Tier 2 (soporte) |

Reglas:

1. **Una persona = varias cuentas**: `agarcia` (correo, navegación), `adm-t2-agarcia` (soporte de PCs), `adm-t1-agarcia` (servidores), `adm-t0-agarcia` (solo si es imprescindible).
2. **Nunca** iniciar sesión con una cuenta de nivel superior en un equipo de nivel inferior (un Domain Admin **jamás** entra por RDP al PC de un usuario: su credencial quedaría en la memoria de ese PC).
3. Se impone técnicamente con GPO de **derechos de inicio de sesión denegados**, **Authentication Policies and Silos**, y **Protected Users**.
4. Las cuentas Tier 0 deberían ser **pocas** (idealmente < 5), sin buzón de correo, con MFA y con acceso *just-in-time*.

> 💡 **Analogía.** El director del banco no abre la cámara acorazada desde el cajero automático de la calle. Si el cajero está manipulado (PC comprometido), le roban la llave maestra. Por eso cada llave solo se usa en su sala.

Microsoft ha evolucionado este modelo a la **Enterprise Access Model** (planos de control, gestión, datos/carga de trabajo, y acceso de usuarios y aplicaciones), que integra la nube (Entra ID) — lo veremos en los capítulos 20 y 33 — pero los principios son los mismos.

---

## 11.10 Administrar y auditar AD con PowerShell

```powershell
Import-Module ActiveDirectory

# Inventario
Get-ADDomain | Select DNSRoot, NetBIOSName, DomainMode, PDCEmulator
Get-ADForest | Select Name, ForestMode, Domains, GlobalCatalogs
(Get-ADUser -Filter *).Count; (Get-ADComputer -Filter *).Count

# Cuentas habilitadas que no inician sesión hace más de 90 días
$limite = (Get-Date).AddDays(-90)
Get-ADUser -Filter {Enabled -eq $true -and LastLogonTimestamp -lt $limite} -Properties LastLogonTimestamp |
  Select SamAccountName, @{n='UltimoLogon';e={[DateTime]::FromFileTime($_.LastLogonTimestamp)}}

# Contraseñas que nunca caducan / no requeridas / sin preautenticación Kerberos
Get-ADUser -Filter {PasswordNeverExpires -eq $true -and Enabled -eq $true} | Select SamAccountName
Get-ADUser -Filter {PasswordNotRequired -eq $true} | Select SamAccountName
Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} | Select SamAccountName

# Cuentas de usuario con SPN (candidatas a Kerberoasting)
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName, PasswordLastSet |
  Select SamAccountName, PasswordLastSet, ServicePrincipalName

# Equipos y cuentas con delegación sin restricciones (excluidos los DC)
Get-ADComputer -Filter {TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516} | Select Name
Get-ADUser -Filter {TrustedForDelegation -eq $true} | Select SamAccountName

# Contraseñas en el campo descripción (¡ocurre!)
Get-ADUser -Filter * -Properties Description | Where-Object Description -match 'pass|contrase|pwd|clave' |
  Select SamAccountName, Description

# Sistemas operativos sin soporte
Get-ADComputer -Filter * -Properties OperatingSystem |
  Group-Object OperatingSystem | Sort Count -Descending | Select Count, Name

# Confianzas
Get-ADTrust -Filter * | Select Name, Direction, TrustType, SIDFilteringQuarantined, SelectiveAuthentication

# Política de contraseñas del dominio y políticas granulares (PSO)
Get-ADDefaultDomainPasswordPolicy
Get-ADFineGrainedPasswordPolicy -Filter *
```

![Auditoría rápida de AD con PowerShell](capturas/ps-auditoria-ad.svg)

### Herramientas de auditoría de AD (defensivas)

| Herramienta | Qué hace | Licencia |
|---|---|---|
| **PingCastle** | Puntuación de riesgo del dominio con informe HTML muy didáctico | Gratuita para uso interno (con condiciones) |
| **Purple Knight** (Semperis) | Evaluación de indicadores de exposición y compromiso de AD y Entra ID | Gratuita |
| **BloodHound CE** | Grafo de caminos de ataque | Open source |
| **Forest Druid** (Semperis) | Caminos hacia Tier 0 desde el punto de vista defensivo | Gratuita |
| **ADRecon** | Informe Excel completo del dominio | Open source |
| **Microsoft Defender for Identity** (MDI) | Sensores en los DC que **detectan ataques** a AD en tiempo real y muestran posturas de seguridad | Comercial (M365 E5) |

## 11.11 Práctica integrada

> 🧪 **Práctica 11.1 — Radiografía de tu dominio.**
> 1. En DC01, ejecuta todos los comandos de la sección 11.10 y anota los hallazgos (¿aparece `svc_sql` con SPN y contraseña antigua?).
> 2. Descarga **PingCastle** y ejecuta `PingCastle.exe --healthcheck --server empresa.local`. Abre el informe HTML: ¿qué puntuación obtienes? ¿Cuáles son las 5 reglas con más puntos?
> 3. Corrige al menos tres hallazgos y vuelve a ejecutarlo.

> 🧪 **Práctica 11.2 — Ver Kerberos en acción.**
> 1. En WS01, como `agarcia`, ejecuta `klist purge` y luego accede a `\\DC01\SYSVOL`.
> 2. Ejecuta `klist`: verás el **TGT** (`krbtgt/EMPRESA.LOCAL`) y un ticket de servicio `cifs/DC01.empresa.local`. Fíjate en el tipo de cifrado.
> 3. En DC01, busca los eventos **4768** y **4769** de `agarcia` en ese minuto.

## Resumen

- AD DS es el sistema de identidad de la red corporativa: quien lo controla, controla la empresa.
- **El bosque es el límite de seguridad**; las OU sirven para organizar, aplicar GPO y delegar.
- Los **DC** y `ntds.dit` contienen todas las credenciales: son **Tier 0**.
- **NTLM** (desafío-respuesta; pass-the-hash y relay) frente a **Kerberos** (TGT, ticket de servicio, krbtgt, SPN, PAC, preautenticación).
- Las **GPO** se aplican en orden LSDOU; quien edita una GPO puede ejecutar código en todos los equipos afectados.
- Los **permisos de AD (ACL)** forman caminos de ataque; **BloodHound** los visualiza, **PingCastle** puntúa el riesgo.
- **Tiering**: las credenciales de nivel superior nunca se usan en equipos de nivel inferior.

## Autoevaluación

1. ¿Por qué se dice que el bosque, y no el dominio, es el límite de seguridad?
2. ¿Qué contiene `ntds.dit` y qué más necesita un atacante para extraer los hashes?
3. Explica con la analogía del parque de atracciones qué es el TGT y el ticket de servicio.
4. ¿Con qué clave está cifrado un ticket de servicio? ¿Qué ataque se deriva de ello?
5. ¿Qué es AdminSDHolder y por qué hay que vigilarlo?
6. ¿Qué permisos de AD permiten un DCSync?
7. ¿Por qué un Domain Admin no debe iniciar sesión en el PC de un usuario?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque los dominios de un bosque confían entre sí de forma transitiva y comparten esquema, configuración y catálogo global; un administrador de un dominio puede escalar a todo el bosque (por ejemplo, abusando de SID History o de la partición de configuración).
2. Los objetos del dominio, incluidos los hashes de contraseñas; se necesita además la clave de arranque del registro **SYSTEM** del DC para descifrarlos.
3. El TGT es la pulsera que te da la taquilla tras enseñar el DNI y te permite pedir entradas; el ticket de servicio es la entrada concreta para una atracción.
4. Con la clave de la **cuenta que ejecuta el servicio** (la del SPN). Si es una cuenta de usuario con contraseña débil, cualquier usuario puede pedir el ticket y crackearlo offline: **Kerberoasting**.
5. Es el objeto cuya ACL se copia cada hora a todas las cuentas y grupos protegidos; si un atacante la modifica, obtiene persistencia sobre todos los administradores.
6. *Replicating Directory Changes* y *Replicating Directory Changes All* (y *In Filtered Set*) sobre el objeto del dominio.
7. Porque su credencial (hash, tickets) queda en la memoria de ese PC; si está comprometido, el atacante la roba y obtiene el control del dominio.
</details>

## Referencias

- Microsoft Learn, *Active Directory Domain Services overview*; *Securing privileged access*; *Enterprise access model*.
- Sean Metcalf, *ADSecurity.org* (referencia esencial de seguridad de AD).
- SpecterOps, *BloodHound CE*; *An ACE Up the Sleeve* (Will Schroeder y Andy Robbins).
- PingCastle: <https://www.pingcastle.com> · Purple Knight: <https://www.semperis.com/purple-knight/>
- RFC 4120 (Kerberos v5); MS-KILE, MS-NLMP (especificaciones de Microsoft).
- CCN-STIC 570 y guías de seguridad para Active Directory.
