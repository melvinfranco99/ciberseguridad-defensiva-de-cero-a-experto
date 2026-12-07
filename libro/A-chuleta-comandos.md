# Apéndice A. Chuleta de comandos del defensor

Referencia rápida de los comandos más usados en el libro. Los comandos que modifican el sistema están marcados con ⚠️: pruébalos primero en el laboratorio.

## A.1 Linux: sistema y procesos

| Tarea | Comando |
|---|---|
| Información del sistema | `uname -a` · `hostnamectl` · `cat /etc/os-release` |
| Usuarios conectados y últimos accesos | `w` · `who` · `last -a \| head` · `lastb \| head` (fallidos) |
| Procesos en árbol | `ps auxf` · `pstree -ap` |
| Proceso: binario, línea de comandos, ficheros | `ls -l /proc/<PID>/exe` · `tr '\0' ' ' < /proc/<PID>/cmdline` · `ls -l /proc/<PID>/fd` |
| Binario borrado aún en ejecución | `ls -l /proc/*/exe 2>/dev/null \| grep deleted` |
| Conexiones de red y proceso | `ss -tunap` · `lsof -i -P -n` |
| Servicios | `systemctl list-units --type=service --state=running` · `systemctl list-unit-files --state=enabled` |
| Temporizadores y cron | `systemctl list-timers --all` · `crontab -l` · `ls -la /etc/cron*` · `cat /var/spool/cron/crontabs/*` |
| Ficheros modificados recientemente | `find / -xdev -mtime -2 -type f 2>/dev/null \| grep -v -E '^/(proc\|sys)'` |
| Ficheros SUID/SGID | `find / -xdev -perm -4000 -o -perm -2000 -type f 2>/dev/null` |
| Claves SSH autorizadas | `find / -name authorized_keys 2>/dev/null -exec ls -l {} \; -exec cat {} \;` |
| Usuarios con UID 0 o con shell | `awk -F: '$3==0' /etc/passwd` · `grep -v -E 'nologin\|false' /etc/passwd` |
| Integridad de paquetes | `debsums -s` (Debian/Ubuntu) · `rpm -Va` (RHEL) |
| Hash de un fichero | `sha256sum fichero` |

## A.2 Linux: logs y auditoría

| Tarea | Comando |
|---|---|
| Logs del sistema | `journalctl -xe` · `journalctl -u ssh --since "1 hour ago"` · `journalctl -p err -b` |
| Accesos SSH | `grep -E 'Accepted\|Failed' /var/log/auth.log` (Debian) · `/var/log/secure` (RHEL) |
| Top IP con fallos SSH | `grep 'Failed password' /var/log/auth.log \| grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' \| sort \| uniq -c \| sort -nr \| head` |
| Uso de sudo | `grep sudo /var/log/auth.log` · `journalctl _COMM=sudo` |
| auditd: buscar | `ausearch -k <clave> -i` · `ausearch -m EXECVE -ts today` · `aureport --auth --failed` |
| ⚠️ auditd: regla | `auditctl -w /etc/passwd -p wa -k identidad` |
| Lynis | `sudo lynis audit system` |

## A.3 Linux: red y bastionado

| Tarea | Comando |
|---|---|
| Interfaces y rutas | `ip -br a` · `ip r` · `resolvectl status` |
| DNS | `dig +short empresa.es MX` · `dig TXT _dmarc.empresa.es` · `dig -x 203.0.113.77` |
| ⚠️ Cortafuegos (ufw) | `ufw default deny incoming && ufw allow from 10.10.0.0/24 to any port 22 && ufw enable` |
| ⚠️ nftables | `nft list ruleset` |
| Captura | `sudo tcpdump -i eth0 -nn -w cap.pcap host 10.10.0.21 and not port 22` |
| Leer una captura | `tcpdump -nn -r cap.pcap 'tcp[tcpflags] & tcp-syn != 0' \| head` · `tshark -r cap.pcap -Y dns -T fields -e dns.qry.name` |
| Zeek | `zeek -C -r cap.pcap` · `cat conn.log \| zeek-cut id.orig_h id.resp_h id.resp_p service duration` |
| Escaneo de tus propios equipos | `nmap -sV -Pn 10.10.0.0/24` · `nmap --script ssl-enum-ciphers -p 443 web` |
| Comprobar TLS | `openssl s_client -connect web:443 -servername web </dev/null \| openssl x509 -noout -dates -subject` |

## A.4 Windows: PowerShell para el defensor

| Tarea | Comando |
|---|---|
| Información | `Get-ComputerInfo \| Select OsName,OsVersion,CsDomain` · `systeminfo` |
| Procesos con línea de comandos y padre | `Get-CimInstance Win32_Process \| Select ProcessId,ParentProcessId,Name,CommandLine` |
| Conexiones con proceso | `Get-NetTCPConnection -State Established \| Select LocalPort,RemoteAddress,RemotePort,OwningProcess,@{n='Proc';e={(Get-Process -Id $_.OwningProcess).Name}}` |
| Servicios | `Get-CimInstance Win32_Service \| Select Name,State,StartMode,PathName` |
| Tareas programadas | `Get-ScheduledTask \| ? State -ne Disabled \| Select TaskName,TaskPath,@{n='Acción';e={$_.Actions.Execute}}` |
| Claves Run | `Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Run, HKCU:\Software\Microsoft\Windows\CurrentVersion\Run` |
| Usuarios y administradores locales | `Get-LocalUser` · `Get-LocalGroupMember Administradores` (o `Administrators`) |
| Hash | `Get-FileHash .\upd.dll -Algorithm SHA256` |
| Firma digital | `Get-AuthenticodeSignature .\fichero.exe` |
| Defender: estado y análisis | `Get-MpComputerStatus` · `Start-MpScan -ScanType QuickScan` · `Get-MpThreatDetection` |
| ⚠️ Reglas ASR | `Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions Enabled` |
| ⚠️ Cortafuegos | `New-NetFirewallRule -DisplayName "Bloquear SMB entrante estaciones" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Block` |
| Directivas aplicadas | `gpresult /h informe.html` · `gpupdate /force` |
| Decodificar PowerShell `-enc` | `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<b64>'))` |

## A.5 Windows: registros de eventos

| Tarea | Comando |
|---|---|
| Últimos inicios de sesión fallidos | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 50` |
| Eventos de las últimas 24 h por ID | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4672;StartTime=(Get-Date).AddDays(-1)}` |
| Campo concreto de un evento | `$e.Properties[5].Value` · o `([xml]$e.ToXml()).Event.EventData.Data` |
| Sysmon | `Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20` |
| PowerShell Script Block | `Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104}` |
| Registros borrados | `Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102}` · System 104 |
| Exportar | `wevtutil epl Security C:\IR\security.evtx` |
| Hayabusa (línea temporal) | `hayabusa csv-timeline -d C:\IR\evtx -o timeline.csv -p verbose` |
| Chainsaw | `chainsaw hunt C:\IR\evtx -s sigma/ --mapping mappings/sigma-event-logs-all.yml` |

## A.6 Active Directory

| Tarea | Comando |
|---|---|
| Miembros de grupos privilegiados | `Get-ADGroupMember "Domain Admins" -Recursive` (o «Admins. del dominio») |
| Cuentas con SPN (kerberoastables) | `Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName,PasswordLastSet` |
| Sin preautenticación (AS-REP) | `Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}` |
| Contraseña que no caduca / inactivas | `Search-ADAccount -PasswordNeverExpires` · `Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly` |
| Delegación no restringida | `Get-ADComputer -Filter {TrustedForDelegation -eq $true}` |
| AdminCount | `Get-ADUser -Filter {AdminCount -eq 1}` |
| Contraseña LAPS (Windows LAPS) | `Get-LAPSADPassword -Identity WS01 -AsPlainText` |
| Replicación | `repadmin /replsummary` · `dcdiag /v` |
| ⚠️ Reset de krbtgt | Script oficial *New-KrbtgtKeys.ps1* (dos veces, con intervalo ≥ vida máxima del ticket) |
| ⚠️ Miembro temporal (JIT) | `Add-ADGroupMember "Domain Admins" -Members agarcia -MemberTimeToLive (New-TimeSpan -Minutes 30)` |
| Auditorías | `PingCastle.exe --healthcheck` · BloodHound CE (SharpHound `-c All`) |

## A.7 Nube

| Tarea | Comando |
|---|---|
| AWS: ¿quién soy? | `aws sts get-caller-identity` |
| AWS: claves de acceso y su antigüedad | `aws iam list-access-keys --user-name <u>` · `aws iam generate-credential-report && aws iam get-credential-report` |
| AWS: eventos de CloudTrail | `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=ConsoleLogin --max-results 20` |
| AWS: hallazgos de GuardDuty | `aws guardduty list-findings --detector-id <id>` |
| ⚠️ AWS: desactivar clave | `aws iam update-access-key --user-name <u> --access-key-id <AKIA…> --status Inactive` |
| AWS: buckets públicos | `aws s3api get-public-access-block --bucket <b>` |
| Azure: contexto | `az account show` · `Connect-MgGraph -Scopes "User.Read.All","AuditLog.Read.All"` |
| Entra: inicios de sesión de un usuario | `Get-MgAuditLogSignIn -Filter "userPrincipalName eq 'agarcia@empresa.es'" -Top 20` |
| ⚠️ Entra: revocar sesiones | `Revoke-MgUserSignInSession -UserId agarcia@empresa.es` |
| Exchange Online: reglas de buzón | `Get-InboxRule -Mailbox agarcia \| Select Name,Enabled,ForwardTo,RedirectTo,DeleteMessage,MoveToFolder` |
| Exchange Online: auditoría unificada | `Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -UserIds agarcia@empresa.es` |
| Postura | `prowler aws` · `prowler azure --az-cli-auth` · `scout aws` |
| Kubernetes | `kubectl auth can-i --list` · `kubectl get pods -A -o wide` · `kube-bench run` |
| Imágenes e IaC | `trivy image nginx:1.27` · `trivy config ./terraform` · `checkov -d .` |

## A.8 Forense y malware

| Tarea | Comando |
|---|---|
| Memoria: lista de procesos y árbol | `vol -f mem.raw windows.pslist` · `windows.pstree` |
| Memoria: inyecciones, red, líneas de comandos | `windows.malfind` · `windows.netscan` · `windows.cmdline` |
| Linux: memoria | `vol -f mem.lime linux.pslist` (requiere símbolos) |
| Triaje Windows | `kape.exe --tsource C: --tdest D:\IR --target KapeTriage` |
| Línea temporal | `log2timeline.py --storage-file caso.plaso imagen.E01` · `psort.py -o l2tcsv -w timeline.csv caso.plaso` |
| Artefactos Eric Zimmerman | `PECmd.exe -d C:\Windows\Prefetch --csv out` · `AmcacheParser.exe -f Amcache.hve --csv out` · `MFTECmd.exe -f $MFT --csv out` |
| Cadenas | `strings -n 8 muestra.bin` · `floss muestra.exe` |
| Capacidades | `capa muestra.exe` |
| Tipo y cabeceras | `file muestra` · `exiftool muestra` · `pecheck`/`pe-sieve` |
| YARA | `yara -r reglas.yar /ruta` |
| Documentos Office | `olevba documento.docm` · `oleid documento.doc` |
| PDF | `pdfid.py f.pdf` · `pdf-parser.py -a f.pdf` |

## A.9 Detección y SIEM

| Tarea | Consulta |
|---|---|
| KQL (Sentinel/Defender): fallos por IP | `SigninLogs \| where ResultType != 0 \| summarize Fallos=count(), Usuarios=dcount(UserPrincipalName) by IPAddress \| where Usuarios > 10` |
| KQL: PowerShell desde Office | `DeviceProcessEvents \| where InitiatingProcessFileName in~ ("winword.exe","excel.exe") and FileName =~ "powershell.exe"` |
| SPL (Splunk): fallos por IP | `index=wineventlog EventCode=4625 \| stats count dc(TargetUserName) as usuarios by IpAddress \| where usuarios>10` |
| Wazuh/Elastic (KQL de Kibana) | `data.win.system.eventID:4625 and data.win.eventdata.ipAddress:203.0.113.77` |
| Sigma: convertir | `sigma convert -t splunk -p splunk_windows reglas/` · `-t kusto` · `-t lucene` |
| Atomic Red Team | `Invoke-AtomicTest T1059.001 -ShowDetailsBrief` · `Invoke-AtomicTest T1059.001 -TestNumbers 1` · `-Cleanup` |
