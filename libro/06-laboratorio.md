# Capítulo 6. Tu laboratorio de prácticas

**Nivel:** 🟢 Principiante · **Tiempo estimado:** 6–10 horas (montaje) · **Certificaciones relacionadas:** todas (la práctica es imprescindible para BTL1, CySA+, CCD, GIAC…)

## Lo que aprenderás

- Por qué necesitas un laboratorio y cómo diseñarlo de forma **segura y aislada**.
- Qué **hardware** necesitas (y alternativas si tienes poco).
- Cómo montar paso a paso: hipervisor, red aislada, **firewall OPNsense/pfSense**, **controlador de dominio Windows Server**, **cliente Windows 11**, **servidores Linux**, **SIEM (Wazuh)**, **Security Onion** y una máquina para **simular ataques**.
- Cómo instalar **Sysmon** y generar telemetría de calidad.
- Cómo **simular ataques** controlados con **Atomic Red Team** para probar tus detecciones.
- Laboratorios en la **nube** sin arruinarte, y plataformas online de entrenamiento defensivo.

> 📌 **Clave.** Un defensor que no ha visto un ataque en sus propios logs no sabe cómo se ve. El laboratorio es donde **rompes cosas sin consecuencias**, generas ataques controlados y aprendes a detectarlos. Es, además, tu mejor material para entrevistas: «lo monté yo y detecté esto así».

---

## 6.1 Diseño del laboratorio

Vamos a construir una **mini-empresa** ficticia llamada **Empresa Lab** con dominio `empresa.local`:

![Topología del laboratorio](img/laboratorio-topologia.svg)

```mermaid
flowchart TB
    INET((Internet)) --- FW
    subgraph HOST["Tu PC (hipervisor)"]
    FW["🧱 OPNsense<br/>WAN: NAT del hipervisor<br/>LAN: 10.10.0.1"]
    subgraph LAN["Red interna aislada 10.10.0.0/24"]
        DC["🗄️ DC01 · Windows Server 2022/2025<br/>AD DS + DNS · 10.10.0.10"]
        WS["💻 WS01 · Windows 11 Enterprise<br/>unido al dominio · 10.10.0.21"]
        LNX["🐧 SRV-LNX01 · Ubuntu Server 24.04<br/>web + SSH · 10.10.0.30"]
        SIEM["📊 SIEM01 · Ubuntu + Wazuh<br/>10.10.0.50"]
        ATK["🧪 Atacante · Kali Linux<br/>10.10.0.66"]
    end
    SO["🔭 Security Onion<br/>(interfaz de monitorización<br/>en modo promiscuo)"]
    end
    FW --- LAN
    LAN -. copia del tráfico .-> SO
```

| Máquina | Sistema | vCPU | RAM | Disco | Función |
|---|---|---|---|---|---|
| FW01 | OPNsense (o pfSense CE) | 1 | 1–2 GB | 20 GB | Firewall, DHCP, salida a Internet controlada |
| DC01 | Windows Server 2022/2025 (evaluación 180 días) | 2 | 4 GB | 60 GB | Controlador de dominio, DNS, GPO, AD CS |
| WS01 | Windows 11 Enterprise (evaluación 90 días) | 2 | 4 GB | 64 GB | Puesto de usuario |
| SRV-LNX01 | Ubuntu Server 24.04 LTS | 1 | 2 GB | 25 GB | Servidor web/SSH a bastionar |
| SIEM01 | Ubuntu Server 24.04 + Wazuh | 4 | 8 GB | 80 GB | SIEM/XDR, recepción de logs |
| SO01 (opcional) | Security Onion 2.4 | 4 | 16 GB | 200 GB | NSM: Zeek, Suricata, capturas |
| ATK01 | Kali Linux | 2 | 4 GB | 40 GB | Simulación de ataques **solo en el laboratorio** |

### Hardware recomendado

| Nivel | Requisitos del PC anfitrión | Qué puedes ejecutar a la vez |
|---|---|---|
| Mínimo | 16 GB RAM, CPU 4 núcleos con virtualización (VT-x/AMD-V), SSD 256 GB libres | FW + DC + WS + Linux (sin Security Onion) |
| Recomendado | 32 GB RAM, 6–8 núcleos, SSD NVMe 500 GB | Todo excepto Security Onion «completo» |
| Ideal | 64 GB RAM, 8+ núcleos, 1 TB NVMe, o un mini-PC/servidor dedicado con **Proxmox** | Todo, incluido Security Onion y varios laboratorios |

> 💡 **Si tienes poco hardware:** enciende solo las máquinas que necesites para cada práctica; usa las plataformas online (sección 6.9); o monta parte en la nube con créditos gratuitos y **alertas de presupuesto**.

### Reglas de oro de seguridad del laboratorio

1. **Aislamiento:** la red del laboratorio debe estar **separada** de tu red doméstica. Usa una **red interna** del hipervisor; la única salida a Internet es a través del firewall del laboratorio, y puedes cortarla cuando trabajes con malware.
2. **Nunca** analices malware real en una VM con carpetas compartidas, portapapeles compartido o conectada a tu red.
3. **Instantáneas** (*snapshots*): haz una instantánea «limpia» de cada VM tras instalarla. Así vuelves atrás en segundos.
4. **Contraseñas** del laboratorio distintas de las tuyas reales.
5. Todo lo que ataques debe ser **tuyo**.

---

## 6.2 Elegir el hipervisor

| Hipervisor | Tipo | Coste | Plataforma | Comentario |
|---|---|---|---|---|
| **VirtualBox** | 2 | Gratis (open source) | Windows, Linux, macOS (Intel; soporte ARM en desarrollo) | El más sencillo para empezar |
| **VMware Workstation Pro / Fusion Pro** | 2 | **Gratis** para uso personal y comercial desde 2024 | Windows, Linux / macOS | Rendimiento y funciones de red avanzadas |
| **Hyper-V** | 1 | Incluido en Windows Pro/Enterprise | Windows | Bueno si ya usas Windows Pro |
| **Proxmox VE** | 1 | Gratis (open source) | Servidor dedicado | Lo mejor para un laboratorio permanente («homelab») |
| **KVM/QEMU + virt-manager** | 1 | Gratis | Linux | Excelente en Linux |
| **UTM** | 2 | Gratis | macOS Apple Silicon | Para Mac con chip M; las VM deben ser ARM (Windows 11 ARM, Ubuntu ARM) |

> ⚠️ **Mac con Apple Silicon (M1–M4):** no ejecutan imágenes x86 de forma eficiente. Usa versiones **ARM64** (Ubuntu, Kali y Windows 11 ARM existen); Windows Server no tiene ISO ARM oficial, así que para Active Directory considera Proxmox en otro equipo o la nube.

En este capítulo usaremos **VirtualBox** en los ejemplos de comandos, pero los pasos son equivalentes en cualquier hipervisor.

---

## 6.3 Paso 1: red interna y firewall OPNsense

### Crear la red interna

En VirtualBox, una «red interna» (*Internal Network*) es un switch virtual sin conexión con el exterior. Solo hay que poner el **mismo nombre** en todas las VMs (`labnet`).

```bash
# Crear la VM del firewall con dos tarjetas: NAT (WAN) e interna (LAN)
$ VBoxManage createvm --name FW01 --ostype FreeBSD_64 --register
$ VBoxManage modifyvm FW01 --memory 2048 --cpus 1 \
    --nic1 nat --nic2 intnet --intnet2 labnet
$ VBoxManage createmedium disk --filename ~/VMs/FW01.vdi --size 20480
$ VBoxManage storagectl FW01 --name SATA --add sata
$ VBoxManage storageattach FW01 --storagectl SATA --port 0 --type hdd --medium ~/VMs/FW01.vdi
$ VBoxManage storageattach FW01 --storagectl SATA --port 1 --type dvddrive --medium ~/ISOs/OPNsense-amd64.iso
```

### Instalar OPNsense

1. Descarga la ISO de <https://opnsense.org/download/> (imagen *dvd*, amd64) y **verifica el hash** SHA-256 (cap. 4).
2. Arranca la VM, inicia sesión como `installer` / `opnsense` y sigue el asistente (ZFS o UFS, disco de 20 GB).
3. Asigna interfaces: **WAN** = `em0` (NAT, DHCP), **LAN** = `em1` (interna).
4. Configura la IP de LAN: `10.10.0.1/24`, activa **DHCP** en LAN con rango `10.10.0.100–10.10.0.200` (los servidores usarán IP fija).
5. Desde una VM de la LAN, entra en `https://10.10.0.1` y completa el asistente: cambia la contraseña de `root`, zona horaria, servidores NTP.

> 💡 Usar un firewall real en el laboratorio te permite practicar **reglas, NAT, logs de firewall, IDS (Suricata integrado en OPNsense)** y cortar Internet al laboratorio con un clic.

---

## 6.4 Paso 2: controlador de dominio (Windows Server)

Descarga **Windows Server 2022 o 2025** en versión de evaluación (180 días) desde el *Microsoft Evaluation Center*. Crea la VM (2 vCPU, 4 GB, 60 GB) en la red `labnet` e instala la edición **Standard (Desktop Experience)**.

### Configuración inicial con PowerShell

```powershell
# 1. Nombre e IP fija
PS C:\> Rename-Computer -NewName DC01 -Restart
PS C:\> New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.10.0.10 -PrefixLength 24 -DefaultGateway 10.10.0.1
PS C:\> Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 127.0.0.1

# 2. Instalar el rol de Active Directory y crear el bosque empresa.local
PS C:\> Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
PS C:\> Install-ADDSForest -DomainName "empresa.local" -DomainNetbiosName "EMPRESA" `
          -InstallDns -SafeModeAdministratorPassword (Read-Host -AsSecureString "Contraseña DSRM")
```

El servidor se reiniciará como **controlador de dominio**. Configura un **reenviador DNS** hacia el firewall (`10.10.0.1`) para que el dominio resuelva nombres de Internet:

```powershell
PS C:\> Add-DnsServerForwarder -IPAddress 10.10.0.1
```

### Poblar el dominio con usuarios y estructura

Una empresa realista tiene unidades organizativas (OU), grupos y usuarios. Este script crea una estructura básica:

```powershell
$base = "DC=empresa,DC=local"
"Usuarios","Equipos","Servidores","Grupos","Admins","Servicios" | ForEach-Object {
    New-ADOrganizationalUnit -Name $_ -Path $base -ProtectedFromAccidentalDeletion $true
}
$deptos = "Contabilidad","RRHH","IT","Ventas","Direccion"
foreach ($d in $deptos) {
    New-ADGroup -Name "GRP_$d" -GroupScope Global -Path "OU=Grupos,$base"
}
$pass = ConvertTo-SecureString "Lab-Cambiame-2026!" -AsPlainText -Force
$usuarios = @(
  @{N="Ana";A="Garcia";D="Contabilidad"}, @{N="Bruno";A="Lopez";D="IT"},
  @{N="Carla";A="Martin";D="RRHH"},       @{N="David";A="Ruiz";D="Ventas"},
  @{N="Elena";A="Sanz";D="Direccion"}
)
foreach ($u in $usuarios) {
    $sam = ($u.N.Substring(0,1) + $u.A).ToLower()
    New-ADUser -Name "$($u.N) $($u.A)" -SamAccountName $sam -UserPrincipalName "$sam@empresa.local" `
      -Path "OU=Usuarios,$base" -AccountPassword $pass -Enabled $true -Department $u.D
    Add-ADGroupMember -Identity "GRP_$($u.D)" -Members $sam
}
# Una cuenta de servicio con SPN (la usaremos para estudiar Kerberoasting en el cap. 12)
New-ADUser -Name "svc_sql" -SamAccountName svc_sql -Path "OU=Servicios,$base" `
  -AccountPassword (ConvertTo-SecureString "Verano2024!" -AsPlainText -Force) -Enabled $true `
  -ServicePrincipalNames "MSSQLSvc/srv-sql01.empresa.local:1433"
```

> ⚠️ **Cuidado.** La cuenta `svc_sql` tiene una contraseña débil **a propósito**, para practicar su detección. Es exactamente el tipo de error que encontrarás en empresas reales.

> 🧪 **Alternativa avanzada: GOAD.** El proyecto **GOAD** (*Game of Active Directory*, de Orange Cyberdefense) despliega automáticamente con Vagrant/Ansible un bosque de AD completo con varios dominios y decenas de configuraciones vulnerables realistas. **Ludus** automatiza laboratorios similares en Proxmox. Son ideales cuando domines lo básico.

---

## 6.5 Paso 3: cliente Windows 11 unido al dominio

Descarga **Windows 11 Enterprise** (evaluación de 90 días). Instálalo en `labnet`, y luego:

```powershell
PS C:\> Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 10.10.0.10
PS C:\> Add-Computer -DomainName empresa.local -NewName WS01 -Credential EMPRESA\Administrator -Restart
```

Inicia sesión como `EMPRESA\agarcia`. Ya tienes una mini-empresa.

### Instalar Sysmon: telemetría de calidad

**Sysmon** (*System Monitor*, de Microsoft Sysinternals) es un servicio gratuito que registra con gran detalle la actividad del sistema: creación de procesos con línea de comandos y hashes, conexiones de red, creación de ficheros, cambios de registro, carga de drivers, consultas DNS… Es la fuente de datos favorita de los equipos azules en Windows (cap. 9).

```powershell
# Descargar Sysmon y una configuración de calidad (p. ej., la de SwiftOnSecurity u Olaf Hartong "sysmon-modular")
PS C:\> Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
PS C:\> Expand-Archive Sysmon.zip -DestinationPath C:\Tools\Sysmon
PS C:\> Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile C:\Tools\Sysmon\sysmonconfig.xml
PS C:\> C:\Tools\Sysmon\Sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmonconfig.xml
```

Comprueba en el *Visor de eventos* → *Registros de aplicaciones y servicios* → *Microsoft* → *Windows* → *Sysmon* → *Operational*. Ejecuta `notepad.exe` y busca el **Event ID 1** (creación de proceso).

> 📌 **Clave.** Instala Sysmon también en **DC01**. Y en Windows 11 24H2 / Server 2025 en adelante, Microsoft está integrando Sysmon como característica opcional del sistema; comprueba si tu versión lo incluye.

### Activar el registro de PowerShell y la auditoría avanzada

Desde **DC01**, crea una GPO vinculada al dominio (lo detallaremos en el cap. 10):

- *Configuración del equipo → Directivas → Plantillas administrativas → Componentes de Windows → Windows PowerShell*: activar **Registro de bloques de script** (*Script Block Logging*, evento 4104) y **Registro de módulos**.
- *Configuración del equipo → Directivas → Configuración de Windows → Configuración de seguridad → Configuración de directiva de auditoría avanzada*: activar auditoría de **inicio de sesión**, **creación de procesos** (evento 4688) con **línea de comandos** incluida, **servicios de directorio**, **Kerberos**, etc.

---

## 6.6 Paso 4: servidor Linux

Instala **Ubuntu Server 24.04 LTS** en `labnet` con IP fija `10.10.0.30`. Ubuntu usa **netplan**:

```yaml
# /etc/netplan/50-lab.yaml
network:
  version: 2
  ethernets:
    enp0s3:
      addresses: [10.10.0.30/24]
      routes:
        - to: default
          via: 10.10.0.1
      nameservers:
        addresses: [10.10.0.10]
        search: [empresa.local]
```

```bash
$ sudo netplan apply
$ sudo apt update && sudo apt -y upgrade
$ sudo apt -y install nginx openssh-server auditd
$ sudo hostnamectl set-hostname srv-lnx01
```

Este servidor lo bastionaremos en el capítulo 8.

---

## 6.7 Paso 5: el SIEM con Wazuh

**Wazuh** es una plataforma **open source** de SIEM/XDR: recibe logs, tiene reglas de detección, monitoriza integridad de ficheros, evalúa configuraciones (CIS), detecta vulnerabilidades e integra respuestas activas. Es perfecta para aprender (y la usan muchas empresas en producción).

```bash
# En SIEM01 (Ubuntu 24.04, 4 vCPU, 8 GB RAM): instalación "todo en uno"
$ curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
$ sudo bash ./wazuh-install.sh -a
# Al terminar muestra la URL https://10.10.0.50 y la contraseña de 'admin'
```

> ⚠️ **Cuidado con `curl | bash`.** Descargar y ejecutar scripts directamente es cómodo pero arriesgado. En un entorno real, **descarga, revisa y verifica** el script antes de ejecutarlo. Comprueba siempre la versión vigente y el procedimiento en la documentación oficial de Wazuh.

Instala el **agente** en cada máquina:

```bash
# Linux (srv-lnx01): sigue el comando generado en el panel (Agents → Deploy new agent)
$ sudo WAZUH_MANAGER='10.10.0.50' WAZUH_AGENT_NAME='srv-lnx01' apt-get install ./wazuh-agent_4.x_amd64.deb
$ sudo systemctl enable --now wazuh-agent
```
```powershell
# Windows (WS01 y DC01)
PS C:\> msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER="10.10.0.50" WAZUH_AGENT_NAME="WS01"
PS C:\> NET START WazuhSvc
```

Para que Wazuh recoja Sysmon, añade en `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

![Panel de Wazuh con agentes conectados](capturas/gui-wazuh-dashboard.png)

**Alternativas** que también puedes probar: **Elastic Stack** (Elasticsearch + Kibana + Elastic Agent, con *Elastic Security* gratuito en su licencia básica), **Splunk** (versión de prueba / *Splunk Free* limitado a 500 MB/día), **Microsoft Sentinel** (en Azure, con coste por ingesta), **Graylog**.

---

## 6.8 Paso 6 (opcional): Security Onion

**Security Onion** es una distribución Linux gratuita para **monitorización de seguridad de red (NSM)**, *threat hunting* y gestión de logs: integra **Zeek**, **Suricata**, **Stenographer** (captura completa de paquetes), **Elasticsearch/Kibana** propios, casos y *hunting*. Necesita dos interfaces: una de gestión y otra de **monitorización** que recibe una **copia** de todo el tráfico.

En VirtualBox, pon la segunda tarjeta en la red `labnet` con **modo promiscuo: Permitir todo**, para que vea el tráfico de las demás VMs. Instala con el modo **EVAL** o **STANDALONE** siguiendo el asistente. Lo usaremos intensamente en los capítulos 14 y 30.

---

## 6.9 Paso 7: simular ataques de forma controlada

Para comprobar que tus defensas detectan, necesitas **generar actividad maliciosa controlada**. Opciones de menor a mayor complejidad:

| Herramienta | Qué hace | Dónde |
|---|---|---|
| **Atomic Red Team** (Red Canary) | Cientos de pruebas pequeñas («atómicas»), cada una mapeada a una técnica ATT&CK | Windows, Linux, macOS |
| **Invoke-AtomicRedTeam** | Ejecutor PowerShell de las pruebas atómicas | Windows / PowerShell Core |
| **MITRE Caldera** | Emulación automatizada de adversarios con agentes | Plataforma propia |
| **Kali Linux** | Distribución con herramientas de pentesting (nmap, Impacket, Hydra…) | VM atacante |
| **Infection Monkey**, **APTSimulator** | Simulación de comportamientos | Varios |

Ejemplo con Atomic Red Team en **WS01** (¡solo en el laboratorio!):

```powershell
PS C:\> IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
PS C:\> Install-AtomicRedTeam -getAtomics
PS C:\> Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1"

# Ver qué hace una prueba antes de ejecutarla
PS C:\> Invoke-AtomicTest T1059.001 -ShowDetailsBrief
# Ejecutar la prueba nº 1 de "Tareas programadas" (persistencia)
PS C:\> Invoke-AtomicTest T1053.005 -TestNumbers 1
# Limpiar lo que creó
PS C:\> Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```

Después, ve al SIEM y busca: ¿se generó alerta? ¿Qué eventos aparecen (Sysmon 1, 4698 de tarea creada…)? Si no hay alerta, **escribe la regla** (cap. 26). Este ciclo —**atacar, observar, detectar, mejorar**— es el corazón del *Purple Teaming*.

```mermaid
flowchart LR
    A[🧪 Ejecutar técnica<br/>Atomic Red Team] --> B[📜 ¿Se generaron logs?]
    B -->|No| C[Mejorar telemetría<br/>Sysmon, auditoría]
    B -->|Sí| D[🚨 ¿Saltó alerta?]
    D -->|No| E[Escribir regla<br/>Sigma / Wazuh / KQL]
    D -->|Sí| F[✅ Documentar cobertura<br/>en ATT&CK Navigator]
    C --> A
    E --> A
```

> ⚠️ **Cuidado.** Desactiva temporalmente Defender **solo** si la práctica lo requiere y **solo en el laboratorio**. Mejor aún: deja Defender activo y observa **qué bloquea** — también es aprendizaje.

---

## 6.10 Laboratorios en la nube

Para los capítulos 18–22 necesitarás cuentas en la nube:

| Plataforma | Opción gratuita | Precauciones |
|---|---|---|
| **AWS** | *Free Tier* (servicios limitados, 6 meses de créditos para cuentas nuevas desde 2025) | Crea **alertas de presupuesto** (AWS Budgets) el primer día; activa MFA en la cuenta *root* y no la uses |
| **Azure** | Cuenta gratuita con crédito inicial (unos 200 USD, 30 días) + servicios gratuitos 12 meses | Alertas de presupuesto en *Cost Management*; borra los *resource groups* al terminar |
| **Microsoft 365** | **Microsoft 365 Developer Program** (inquilino E5 de pruebas, sujeto a requisitos de elegibilidad) o pruebas de 30 días de E5 | Ideal para SharePoint, Exchange Online, Purview, Defender |
| **Google Cloud** | Crédito inicial de 300 USD (90 días) + *Always Free* | Alertas de presupuesto |

> 🛡️ **Defensa de tu propia cuenta de laboratorio.** Las cuentas de laboratorio comprometidas acaban minando criptomonedas con tu tarjeta de crédito. **MFA en root**, **no subas claves de acceso a GitHub** (hay bots que las buscan en segundos), **alertas de presupuesto** y **borra recursos** al acabar.

---

## 6.11 Plataformas de entrenamiento online (defensivas)

| Plataforma | Enfoque | Coste |
|---|---|---|
| **TryHackMe** | Rutas guiadas: *SOC Level 1*, *SOC Level 2*, *Cyber Defense*, *DFIR* | Gratis / suscripción |
| **LetsDefend** | Simulador de SOC con alertas reales, *playbooks*, casos | Gratis / suscripción |
| **Blue Team Labs Online (BTLO)** | Retos de investigación (forense, logs, phishing) | Gratis / suscripción |
| **CyberDefenders** | Laboratorios de DFIR, *threat hunting*, SIEM; preparan para **CCD** | Gratis / suscripción |
| **Hack The Box – Sherlocks** y *HTB Academy (SOC Analyst path)* | Investigaciones defensivas; prepara la certificación **CDSA** | Gratis / suscripción |
| **Splunk Boss of the SOC (BOTS)** | Conjuntos de datos y retos con Splunk | Gratis |
| **Microsoft Learn** | Laboratorios para SC-200, AZ-500 con *sandbox* | Gratis |
| **AWS Skill Builder / Workshops** | Laboratorios de seguridad en AWS | Gratis / suscripción |
| **Detection Engineering / ATT&CK Range**, **Malware Traffic Analysis** | Capturas PCAP reales con ejercicios | Gratis |

> 🎓 **Certificación.** Las certificaciones prácticas defensivas (BTL1/BTL2 de Security Blue Team, CCD de CyberDefenders, CDSA de Hack The Box, OSDA de OffSec) consisten en **investigar incidentes en un entorno real durante horas**. Este laboratorio y estas plataformas son el entrenamiento directo para ellas.

---

## 6.12 Lista de comprobación final

- [ ] Hipervisor instalado y virtualización activa en la BIOS/UEFI.
- [ ] Red interna `labnet` aislada de tu red doméstica.
- [ ] OPNsense dando DHCP y salida a Internet controlada.
- [ ] DC01 con `empresa.local`, OUs, grupos, usuarios y cuenta de servicio.
- [ ] WS01 unido al dominio, con **Sysmon** y registro de PowerShell.
- [ ] SRV-LNX01 con Nginx, SSH y auditd.
- [ ] SIEM01 con Wazuh y agentes en todas las máquinas.
- [ ] (Opcional) Security Onion viendo el tráfico.
- [ ] Atomic Red Team instalado en WS01.
- [ ] **Instantáneas limpias** de todas las VMs.
- [ ] Cuentas cloud con MFA y alertas de presupuesto.

> 🧪 **Práctica 6.1 — Tu primera detección de extremo a extremo.**
> 1. Desde ATK01 (Kali), lanza 20 intentos de SSH fallidos contra SRV-LNX01:
>    ```bash
>    $ for i in $(seq 1 20); do sshpass -p "mal$i" ssh -o StrictHostKeyChecking=no root@10.10.0.30 exit; done
>    ```
> 2. En SRV-LNX01, revisa `journalctl -u ssh` (o `/var/log/auth.log`).
> 3. En Wazuh, busca las alertas de la regla **5710/5712** (intentos de SSH fallidos / fuerza bruta).
> 4. Documenta: hora, IP origen, usuario atacado, número de intentos, regla que saltó, acción propuesta.
>
> ¡Enhorabuena: acabas de hacer un ciclo completo de detección y triaje!

## Resumen

- El laboratorio es **imprescindible**: es donde se aprende a ver ataques en los logs.
- Diseño: red **aislada** + firewall + DC + cliente + Linux + SIEM (+ NSM + atacante).
- **Sysmon**, el registro de PowerShell y la **auditoría avanzada** son la base de la telemetría en Windows.
- **Wazuh** es un SIEM/XDR libre ideal para aprender; alternativas: Elastic, Splunk, Sentinel.
- **Atomic Red Team** permite simular técnicas ATT&CK y validar detecciones (Purple Team).
- Complementa con plataformas online (TryHackMe, LetsDefend, BTLO, CyberDefenders, HTB Sherlocks).

## Referencias

- Microsoft Evaluation Center (Windows Server / Windows 11 Enterprise).
- OPNsense: <https://docs.opnsense.org> · Wazuh: <https://documentation.wazuh.com> · Security Onion: <https://docs.securityonion.net>
- Sysmon: <https://learn.microsoft.com/sysinternals/downloads/sysmon> · configuraciones: SwiftOnSecurity/sysmon-config, olafhartong/sysmon-modular.
- Atomic Red Team: <https://github.com/redcanaryco/atomic-red-team>
- GOAD: <https://github.com/Orange-Cyberdefense/GOAD> · Ludus: <https://ludus.cloud>
