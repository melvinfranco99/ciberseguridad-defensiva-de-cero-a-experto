# Capítulo 29. Análisis forense digital

**Nivel:** 🟠 Avanzado → 🔴 Experto · **Tiempo estimado:** 18 horas · **Certificaciones relacionadas:** **GCFA**, **GCFE**, GNFA, GCFR (cloud), EnCE, CHFI, Magnet MCFE, BTL2, CCFE/CDFE

## Lo que aprenderás

- Principios del forense: **orden de volatilidad**, integridad (hashes), **cadena de custodia**, documentación; norma **ISO/IEC 27037** y el marco legal español.
- **Adquisición**: memoria RAM, discos, triaje rápido (KAPE, Velociraptor, UAC), entornos cloud.
- **Análisis de memoria** con **Volatility 3**.
- **Artefactos de Windows**: Prefetch, Amcache, Shimcache, registro, LNK/JumpLists, ShellBags, SRUM, MFT/USN, eventos, navegadores.
- **Artefactos de Linux** y **macOS** esenciales.
- Construcción de **supertimelines** (Plaso, Timeline Explorer).
- Forense en la **nube**.
- El **informe forense** y su valor probatorio.

> 💡 **Analogía.** El analista forense es como el **equipo de investigación de la escena del crimen**: antes de tocar nada, **fotografía** (adquisición), **mete cada prueba en su bolsa precintada y firmada** (hash y cadena de custodia), recoge primero lo que se evapora (la memoria, como las huellas en un cristal empañado) y después **reconstruye la secuencia de los hechos** con todas las pistas. Si una prueba se contamina o no se puede demostrar quién la tuvo, **no vale ante un juez**.

---

## 29.1 Principios

### Orden de volatilidad (RFC 3227)

Recoge primero lo que desaparece antes:

| Orden | Evidencia | Duración |
|---|---|---|
| 1 | **Registros de CPU, caché** | Nanosegundos (en la práctica, no se recoge) |
| 2 | **Memoria RAM**: procesos, conexiones, claves, malware *fileless* | Hasta que se apague o se sobrescriba |
| 3 | **Estado de red**, tablas ARP, conexiones, sesiones | Segundos a minutos |
| 4 | **Procesos en ejecución** | |
| 5 | **Disco** (ficheros, metadatos, espacio no asignado) | Días a años (salvo sobrescritura) |
| 6 | **Logs remotos**, copias de seguridad | Según retención |
| 7 | **Soportes de archivo** | Años |

### Integridad y cadena de custodia

| Principio | Cómo |
|---|---|
| **No alterar el original** | Bloqueadores de escritura (*write blockers*) físicos o por software; trabajar sobre **copias** |
| **Hash** | Calcular **SHA-256** (y a menudo MD5/SHA-1 por compatibilidad) del original y de la copia; deben coincidir |
| **Cadena de custodia** | Registro de **quién** tuvo la evidencia, **cuándo**, **dónde** y **para qué**, desde la recogida hasta el juicio |
| **Documentar todo** | Notas con hora, fotos, comandos ejecutados, herramientas y versiones |
| **Reproducibilidad** | Otro perito debe poder llegar a las mismas conclusiones |
| **Mínima intrusión** | En sistemas vivos, cada acción altera algo: usa herramientas desde soportes externos y documenta el impacto |

```bash
$ sha256sum WS01-disco.E01 | tee WS01-disco.E01.sha256
$ ewfverify WS01-disco.E01         # verifica hashes internos de una imagen EWF/E01
```

> 📌 **Marco normativo.** **ISO/IEC 27037** (identificación, recogida, adquisición y preservación), **27041** (validación de métodos), **27042** (análisis e interpretación) y **27043** (proceso de investigación). En España, la prueba digital se rige por la **Ley de Enjuiciamiento Criminal** y la **LEC**; el **perito informático** debe garantizar la integridad y la cadena de custodia. Si el incidente puede acabar en tribunales o en un despido disciplinario, implica a Legal **desde el principio** y considera un perito externo.

---

## 29.2 Adquisición

### Memoria

| Sistema | Herramientas |
|---|---|
| Windows | **WinPmem**, **DumpIt** (Magnet), **FTK Imager**, **Belkasoft RAM Capturer**, recogida remota con Velociraptor o el EDR |
| Linux | **AVML** (Microsoft), **LiME** (módulo de kernel) |
| macOS | Muy restringido por SIP en Apple Silicon; herramientas comerciales |
| Virtual | Snapshot de la VM con memoria (`.vmem` + `.vmsn` en VMware, *checkpoint* en Hyper-V) — muy cómodo y poco intrusivo |
| Ficheros útiles | `hiberfil.sys` (hibernación), `pagefile.sys`, `swapfile.sys`, volcados de fallo |

```powershell
PS E:\> .\winpmem_mini_x64.exe E:\evidencias\WS01-mem.raw
PS E:\> Get-FileHash E:\evidencias\WS01-mem.raw -Algorithm SHA256
```

```bash
$ sudo ./avml /mnt/usb/srv-lnx01-mem.lime
```

### Disco

| Método | Uso |
|---|---|
| **Imagen física** (bit a bit) con **FTK Imager**, `dd`/`dc3dd`/`dcfldd`, `ewfacquire`, Guymager | Forense completo, valor probatorio |
| **Imagen lógica** | Solo ficheros/particiones relevantes |
| **Snapshot cloud** del volumen (EBS, disco gestionado de Azure, PD de GCP) | Forense en la nube |
| **Cifrado de disco** | Si el equipo está **encendido y desbloqueado**, adquiere en vivo o recupera la **clave de recuperación de BitLocker** (AD/Entra ID/Intune) antes de apagar |

```bash
$ sudo ewfacquire -t /mnt/evid/WS01-disco -C INC-0412 -E 001 -e "Analista" -D "Disco WS01" -f encase6 /dev/sdb
$ sudo dc3dd if=/dev/sdb hof=/mnt/evid/srv01.dd hash=sha256 log=/mnt/evid/srv01.log
```

### Triaje rápido (recogida dirigida)

En incidentes con muchos equipos, no se hacen imágenes completas de todos: se recogen **los artefactos clave** en minutos.

| Herramienta | Descripción |
|---|---|
| **KAPE** (Kroll) | *Targets* (qué recoger: `!SANS_Triage`, `KapeTriage`) y *Modules* (qué procesar: EZ Tools) |
| **Velociraptor** | Colecciones offline o remotas (`Windows.KapeFiles.Targets`), a escala |
| **UAC** (*Unix-like Artifacts Collector*) | Linux, macOS, ESXi y otros Unix |
| **CyLR**, **DFIR ORC** (ANSSI) | Alternativas |

```powershell
PS C:\KAPE> .\kape.exe --tsource C: --tdest E:\INC-0412\WS01\tout --target !SANS_Triage --vss false `
                       --mdest E:\INC-0412\WS01\mout --module !EZParser --zip WS01
```

```bash
$ sudo ./uac -p ir_triage /mnt/usb/      # recogida de triaje en Linux
```

---

## 29.3 Análisis de memoria con Volatility 3

**Volatility 3** analiza volcados de memoria de Windows, Linux y macOS. Ya no necesita «perfiles» (usa tablas de símbolos que descarga automáticamente para Windows).

| Plugin | Para qué |
|---|---|
| `windows.info` | Información del sistema del volcado |
| `windows.pslist` / `windows.pstree` / `windows.psscan` | Procesos (lista enlazada, árbol, **escaneo de estructuras**: encuentra procesos **ocultos** o terminados) |
| `windows.cmdline` | Línea de comandos de cada proceso |
| `windows.netscan` / `windows.netstat` | Conexiones de red |
| `windows.dlllist`, `windows.handles` | DLL y *handles* |
| `windows.malfind` | Regiones de memoria **ejecutables y escribibles** sin fichero asociado (inyección de código) |
| `windows.svcscan` | Servicios |
| `windows.registry.printkey`, `windows.registry.hivelist` | Registro en memoria |
| `windows.filescan`, `windows.dumpfiles` | Ficheros en caché y extracción |
| `windows.hashdump`, `windows.lsadump` | Hashes y secretos (para evaluar impacto) |
| `windows.vadyarascan` / `yarascan` | Buscar con reglas YARA en memoria |
| `linux.pslist`, `linux.bash`, `linux.sockstat` | Equivalentes en Linux (historial de bash en memoria) |

```bash
$ vol -f WS01-mem.raw windows.info
$ vol -f WS01-mem.raw windows.pstree
$ vol -f WS01-mem.raw windows.cmdline --pid 6120
$ vol -f WS01-mem.raw windows.netscan | grep -E "ESTABLISHED|CLOSE_WAIT"
$ vol -f WS01-mem.raw windows.malfind --pid 7344 --dump
$ vol -f WS01-mem.raw windows.vadyarascan --yara-file reglas/cobaltstrike.yar
```

![Volatility 3 encontrando un proceso con código inyectado](capturas/volatility-malfind.svg)

> 🔍 **Qué buscar en memoria:** procesos con **padre anómalo** (cap. 9: `svchost.exe` cuyo padre no es `services.exe`), nombres parecidos a los del sistema (`scvhost.exe`, `lsasss.exe`), procesos en rutas raras, `rundll32` sin argumentos, conexiones de procesos que no deberían conectarse, regiones **RWX** con cabecera `MZ` (malfind), herramientas en memoria (Cobalt Strike, Mimikatz), procesos que aparecen en `psscan` pero no en `pslist` (ocultos).

**MemProcFS** (Ulf Frisk) monta la memoria como un **sistema de ficheros** navegable, muy útil para análisis rápido; **Volatility Workbench** ofrece interfaz gráfica.

---

## 29.4 Artefactos de Windows

![Mapa de artefactos forenses de Windows](img/artefactos-windows.svg)

| Pregunta | Artefactos | Herramientas (Eric Zimmerman *EZ Tools* y otras) |
|---|---|---|
| **¿Qué se ejecutó?** | **Prefetch** (`C:\Windows\Prefetch\*.pf`: nombre, nº de ejecuciones, últimas 8 fechas, ficheros cargados), **Amcache.hve** (ruta, SHA-1, primera ejecución/instalación), **Shimcache/AppCompatCache** (en el registro SYSTEM: presencia del fichero; en Win10+ no prueba ejecución por sí solo), **BAM/DAM** (última ejecución por usuario), **UserAssist** (programas lanzados desde el Explorador), **SRUM** (uso de recursos y red por aplicación, ~30–60 días), eventos 4688/Sysmon 1 | PECmd, AmcacheParser, AppCompatCacheParser, RECmd, SrumECmd |
| **¿Qué ficheros se abrieron?** | **LNK** (accesos directos automáticos en `Recent`), **JumpLists**, **RecentDocs** y **OpenSaveMRU** en NTUSER.DAT, **ShellBags** (carpetas visitadas, incluso en USB o red), historial de Office (*File MRU*) | LECmd, JLECmd, SBECmd, RECmd |
| **¿Qué pasó con los ficheros?** | **$MFT** (todos los ficheros con marcas de tiempo `$STANDARD_INFORMATION` y `$FILE_NAME`), **$UsnJrnl:$J** (diario de cambios: creaciones, renombrados, borrados), **$LogFile**, **papelera** (`$Recycle.Bin`), **Volume Shadow Copies** | MFTECmd, RBCmd, vss tools |
| **¿Quién inició sesión y cómo?** | **Security.evtx** (4624/4625/4634/4672/4648), RDP (TerminalServices-*, 1149, 21/24/25), **SAM** (usuarios locales), **ProfileList** | EvtxECmd, Hayabusa, Chainsaw |
| **¿Qué dispositivos USB?** | Registro **USBSTOR**, **MountedDevices**, `setupapi.dev.log`, eventos de *Partition/Diagnostic* (1006), **Kernel-PnP** | USB Detective, RECmd |
| **¿Qué persistencias?** | Run/RunOnce, servicios (registro SYSTEM y 7045), tareas (`C:\Windows\System32\Tasks` y 4698), WMI (`OBJECTS.DATA`), carpetas de inicio | Autoruns, RECmd, PyWMIPersistenceFinder |
| **¿Qué navegó?** | Historial de **Chrome/Edge** (SQLite `History`), **Firefox** (`places.sqlite`), descargas, caché, cookies | Hindsight, BrowsingHistoryView, DB Browser for SQLite |
| **¿Movimiento lateral?** | 4624 tipo 3/10 en el destino, 4648 en el origen, servicios creados (PsExec: `PSEXESVC`), **RDP Bitmap Cache** (fragmentos de pantalla en el origen), `Microsoft-Windows-WinRM`, WMI-Activity | bmc-tools, Hayabusa |

> ⚠️ **Marcas de tiempo y *timestomping*.** Los atacantes pueden modificar las fechas de un fichero (T1070.006). Compara `$STANDARD_INFORMATION` (fácil de alterar con APIs) con `$FILE_NAME` (más difícil) en la MFT, y contrasta con el `$UsnJrnl`: las incoherencias delatan la manipulación.

### Analizar eventos a gran velocidad: Hayabusa y Chainsaw

```bash
# Hayabusa (Yamato Security): línea temporal de eventos con reglas Sigma incorporadas
$ hayabusa csv-timeline -d ./WS01/Windows/System32/winevt/Logs -o ws01-timeline.csv -p verbose
$ hayabusa logon-summary -d ./WS01/Windows/System32/winevt/Logs
# Chainsaw (WithSecure): búsqueda y detección con Sigma sobre EVTX
$ chainsaw hunt ./WS01/Windows/System32/winevt/Logs -s sigma/rules --mapping mappings/sigma-event-logs-all.yml -r rules/
```

---

## 29.5 Artefactos de Linux y macOS

| Pregunta | Linux | macOS |
|---|---|---|
| Inicios de sesión | `/var/log/auth.log` o `secure`, `journalctl`, `wtmp`/`btmp`/`lastlog` (`last`, `lastb`) | *Unified Logs* (`log show`), `/private/var/log/` |
| Comandos ejecutados | `~/.bash_history`, `~/.zsh_history` (fácil de borrar), **auditd** (`execve`), *process accounting* | `~/.zsh_history`, Unified Logs, KnowledgeC |
| Persistencia | **cron** (`/etc/cron*`, `/var/spool/cron`), **systemd** (unidades y *timers*), `~/.ssh/authorized_keys`, `/etc/rc.local`, `.bashrc`/`.profile`, `ld.so.preload`, módulos del kernel, usuarios nuevos en `/etc/passwd` | **LaunchAgents/LaunchDaemons** (`~/Library/LaunchAgents`, `/Library/Launch*`), *Login Items*, perfiles de configuración |
| Ficheros | Marcas MAC(B) del sistema de ficheros (ext4 incluye creación `crtime`), `/tmp`, `/dev/shm`, `/var/tmp` (malware), ficheros ocultos | `.DS_Store`, **FSEvents**, atributos de cuarentena (`com.apple.quarantine`: de dónde se descargó) |
| Red | `ss`, `/proc/net/*`, logs del firewall | |
| Paquetes | `/var/log/dpkg.log`, `/var/log/apt/history.log`, `rpm -Va` (verificar integridad) | `InstallHistory.plist` |

```bash
# Linux vivo: triaje rápido (desde binarios de confianza en un USB, documentando todo)
$ date -u; uname -a; uptime
$ ps auxwf; ss -tupan; lsof -i -n -P
$ ls -la /tmp /dev/shm /var/tmp
$ find / -xdev -type f -mtime -3 -not -path "/proc/*" 2>/dev/null | head -200
$ cat /etc/passwd | awk -F: '$3==0'                      # cuentas con UID 0
$ for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u $u 2>/dev/null | sed "s/^/$u: /"; done
$ systemctl list-timers --all; systemctl list-unit-files --state=enabled
$ ls -la /proc/*/exe 2>/dev/null | grep deleted           # procesos cuyo binario fue borrado
```

---

## 29.6 Supertimelines

La **línea temporal** combina marcas de tiempo de **todas** las fuentes (sistema de ficheros, registro, eventos, navegadores, Prefetch…) en una sola vista ordenada.

```bash
# Plaso (log2timeline): genera una base de datos de eventos de toda una imagen o directorio de triaje
$ log2timeline.py --storage-file ws01.plaso WS01-disco.E01
$ psort.py -o l2tcsv -w ws01-supertimeline.csv ws01.plaso "date > '2026-12-06 00:00:00' AND date < '2026-12-08 00:00:00'"
```

Herramientas de visualización: **Timeline Explorer** (EZ Tools), **Timesketch** (Google, colaborativo), Excel con filtros.

> 💡 **Técnica del pivote.** Empieza por un hecho conocido (la hora de la alerta del EDR, el fichero `upd.dll`) y mira **qué pasó justo antes y después** en la línea temporal: ¿qué descargó el usuario? ¿qué se ejecutó? ¿qué se creó? Cada nuevo hallazgo es un nuevo punto de pivote.

---

## 29.7 Forense en la nube

| Aspecto | Consideraciones |
|---|---|
| **Logs del plano de control** | CloudTrail, Activity Log, Audit Logs, UAL de M365: suelen ser **la evidencia principal**. Expórtalos y calcula su hash |
| **Volúmenes** | Snapshot → compartir con la **cuenta forense** → crear volumen → montarlo en una instancia forense en **solo lectura** |
| **Memoria** | Requiere herramientas en la instancia (AVML vía SSM/Run Command) antes de pararla |
| **Retención** | Los logs nativos tienen retención limitada (p. ej., 90 días de *Event history* en CloudTrail, 30 días por defecto en sign-in logs de Entra ID con P1/P2): **expórtalos pronto** |
| **Contenedores** | Efímeros: el contenedor comprometido puede desaparecer al reescalar; usa `docker checkpoint`/`kubectl debug`, captura del sistema de ficheros del contenedor y logs del runtime antes de eliminarlo |
| **Herramientas** | Microsoft-Extractor-Suite, Invictus *Cloud forensics*, **Cado/Darktrace** (comercial), *aws-ir*, *Sprinkler* |

## 29.8 El informe forense

| Sección | Contenido |
|---|---|
| **Identificación** | Caso, perito, fecha, solicitante, objeto de la pericia |
| **Resumen ejecutivo** | Conclusiones en lenguaje claro |
| **Evidencias** | Descripción, origen, hashes, cadena de custodia |
| **Metodología** | Herramientas y versiones, procedimientos, normas aplicadas (ISO/IEC 27037/27042) |
| **Análisis y hallazgos** | Hechos observados, con referencias a las evidencias (capturas, rutas, marcas de tiempo) |
| **Línea temporal** | Secuencia de hechos relevantes |
| **Conclusiones** | Respuesta a las preguntas planteadas, **separando hechos de interpretaciones**, con su nivel de certeza |
| **Anexos** | IOC, listados, salidas de herramientas |

> 📌 **Clave.** Un buen informe forense **no especula**: «el fichero `upd.dll` se creó a las 07:13:12 UTC según `$UsnJrnl` y `$MFT` ($FN)», no «el atacante entró por la mañana». Si algo es una inferencia, dilo explícitamente y con qué grado de confianza.

## 29.9 Práctica integrada

> 🧪 **Práctica 29.1 — Memoria.** En el laboratorio, ejecuta en WS01 una simulación de malware (por ejemplo, un *beacon* de un framework de C2 de laboratorio como **Sliver** contra ATK01) y adquiere la memoria con WinPmem. Con Volatility 3: encuentra el proceso, su padre, su línea de comandos, su conexión y las regiones inyectadas (`malfind`). Calcula y documenta los hashes.

> 🧪 **Práctica 29.2 — Triaje con KAPE y EZ Tools.** Recoge `!SANS_Triage` de WS01 tras las prácticas de capítulos anteriores. Procesa con `!EZParser` y responde: ¿qué se ejecutó desde `C:\Users\Public`? ¿Cuándo por primera vez (Amcache, Prefetch)? ¿Qué tareas se crearon? ¿Qué USB se conectaron? Construye la línea temporal con Timeline Explorer.

> 🧪 **Práctica 29.3 — Retos públicos.** Resuelve casos de **CyberDefenders** (laboratorios de forense de endpoint, memoria y red), **Blue Team Labs Online**, los retos de **DFIR Madness** o las imágenes del **NIST CFReDS**. Los informes de **The DFIR Report** son excelentes para entender casos reales paso a paso.

## Resumen

- Principios: **orden de volatilidad**, **no alterar**, **hash**, **cadena de custodia**, documentación; ISO/IEC 27037.
- Adquisición: memoria (WinPmem, AVML), disco (FTK Imager, ewfacquire, dc3dd), **triaje** (KAPE, Velociraptor, UAC), snapshots cloud; cuidado con el cifrado.
- **Volatility 3**: pstree, psscan, cmdline, netscan, **malfind**, yarascan.
- Windows: **Prefetch, Amcache, Shimcache, BAM, UserAssist, SRUM, LNK, JumpLists, ShellBags, MFT/USN, EVTX**, navegadores; Hayabusa y Chainsaw para eventos.
- Linux/macOS: logs de autenticación, historiales, cron/systemd/LaunchAgents, `/tmp` y `/dev/shm`.
- **Supertimeline** con Plaso y pivotes; forense cloud basado en logs y snapshots; informe que separa hechos e interpretaciones.

## Autoevaluación

1. ¿Por qué se adquiere la memoria antes que el disco?
2. ¿Qué es la cadena de custodia?
3. ¿Qué plugin de Volatility usarías para encontrar código inyectado?
4. ¿Qué diferencia hay entre Prefetch y Shimcache como prueba de ejecución?
5. ¿Cómo detectarías *timestomping* en NTFS?
6. ¿Qué precaución tomarías antes de apagar un portátil con BitLocker?
7. ¿Qué es una supertimeline?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque es volátil: al apagar se pierde (procesos, conexiones, claves, malware que solo reside en memoria).
2. El registro documentado de quién ha tenido una evidencia, cuándo, dónde y para qué, desde su recogida hasta su presentación, que garantiza que no ha sido alterada.
3. `windows.malfind` (complementado con `vadyarascan`).
4. Prefetch indica ejecución (con contador y fechas); Shimcache indica que el sistema «vio» el fichero y, en versiones modernas de Windows, no prueba por sí solo su ejecución.
5. Comparando las marcas `$STANDARD_INFORMATION` y `$FILE_NAME` de la MFT y contrastando con el `$UsnJrnl` y otras fuentes; las incoherencias (p. ej., SI anterior a FN o con nanosegundos a cero) indican manipulación.
6. Adquirir la memoria y/o una imagen en vivo con el volumen desbloqueado, o asegurarse de tener la **clave de recuperación** de BitLocker.
7. Una línea temporal que combina las marcas de tiempo de todas las fuentes de evidencia (sistema de ficheros, registro, eventos, navegadores…) en una única vista ordenada.
</details>

## Referencias

- RFC 3227 (*Guidelines for Evidence Collection and Archiving*); ISO/IEC 27037, 27041, 27042, 27043.
- SANS, pósteres *Windows Forensic Analysis* (*Evidence of…*) y *Hunt Evil*; cursos FOR500/FOR508.
- Eric Zimmerman's Tools: <https://ericzimmerman.github.io> · KAPE · Velociraptor.
- The Volatility Foundation, *Volatility 3 documentation*; *The Art of Memory Forensics* (Ligh, Case, Levy, Walters).
- Plaso: <https://plaso.readthedocs.io> · Timesketch · Hayabusa · Chainsaw.
- The DFIR Report: <https://thedfirreport.com> · CyberDefenders · NIST CFReDS.
