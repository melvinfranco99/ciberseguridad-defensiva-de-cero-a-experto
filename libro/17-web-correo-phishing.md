# Capítulo 17. Seguridad web, correo electrónico y phishing

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 12 horas · **Certificaciones relacionadas:** Security+, CySA+, BTL1 (dominio de phishing), GWEB, CSSLP, SC-200 (Defender for Office 365)

## Lo que aprenderás

- El **OWASP Top 10** desde el punto de vista del defensor: qué es cada riesgo, cómo se ve en los logs y cómo se mitiga.
- **WAF**, cabeceras de seguridad, gestión de sesiones y APIs.
- Cómo **detectar ataques web** en los logs de Nginx/Apache/IIS.
- Cómo funciona el **correo electrónico** (SMTP, MX, cabeceras) y cómo se protege: **SPF, DKIM, DMARC**, MTA-STS, BIMI.
- **Analizar un correo de phishing** paso a paso, como en un SOC.
- Proteger el correo corporativo: pasarelas, *sandboxing*, reescritura de URL, protección contra BEC y suplantación.
- Programas de **concienciación** que funcionan.

---

## Parte A — Seguridad web

## 17.1 OWASP Top 10 visto por el defensor

**OWASP** (*Open Worldwide Application Security Project*) publica el **Top 10** de riesgos de aplicaciones web. La edición vigente durante años ha sido la de **2021**, y en 2025 se publicó una actualización; las categorías esenciales son estables. Esta tabla usa la de 2021 como referencia y anota las novedades de 2025.

| # (2021) | Riesgo | Qué es (sencillo) | Cómo se ve en los logs | Mitigación |
|---|---|---|---|---|
| **A01** | **Control de acceso roto** | El usuario puede hacer o ver lo que no debe (ver pedidos de otros cambiando un número en la URL: IDOR) | Accesos secuenciales a `/pedido/1001`, `/1002`, `/1003`…; usuarios normales accediendo a `/admin` | Comprobar permisos **en el servidor en cada petición**; denegar por defecto |
| **A02** | **Fallos criptográficos** | Datos sensibles sin cifrar o con cifrado débil | Tráfico HTTP en claro, TLS antiguo | TLS 1.2+/HSTS, cifrar datos en reposo, hash de contraseñas con Argon2/bcrypt (cap. 4) |
| **A03** | **Inyección** (SQL, comandos, LDAP… y **XSS**) | Datos del usuario se interpretan como código | `' OR 1=1--`, `UNION SELECT`, `; cat /etc/passwd`, `<script>` en parámetros | **Consultas parametrizadas**, validación, codificación de salida, mínimo privilegio en la BBDD |
| **A04** | **Diseño inseguro** | Fallos de lógica de negocio desde el diseño | Abusos de flujos (cupones infinitos) | Modelado de amenazas (cap. 5), requisitos de seguridad |
| **A05** | **Configuración de seguridad incorrecta** | Paneles por defecto, listados de directorio, errores detallados, *buckets* abiertos | Accesos a `/phpinfo.php`, `/.git/`, `/server-status` | Bastionado, despliegues automatizados, revisión |
| **A06** | **Componentes vulnerables y obsoletos** | Librerías o frameworks con CVE conocidos (Log4Shell, Struts) | Cadenas de explotación conocidas (`${jndi:ldap://`) | Inventario (SBOM), **SCA**, parches (cap. 22, 32) |
| **A07** | **Fallos de identificación y autenticación** | Fuerza bruta, sesiones que no caducan, contraseñas débiles | Muchos `POST /login` fallidos | MFA, limitación de intentos, gestión de sesiones segura |
| **A08** | **Fallos de integridad de software y datos** | Actualizaciones o pipelines sin verificar; deserialización insegura | | Firmas, CI/CD seguro (cap. 22) |
| **A09** | **Fallos de registro y monitorización** | No registrar o no vigilar | (¡La ausencia de logs!) | Logs útiles, centralizados, con alertas |
| **A10** | **SSRF** (*Server-Side Request Forgery*) | Hacer que el servidor haga peticiones a donde el atacante quiere (p. ej., al servicio de metadatos de la nube) | Parámetros con `http://169.254.169.254/` o `http://localhost` | Listas de destinos permitidos, IMDSv2 (cap. 19), segmentación de salida |

> 📌 **Novedades de OWASP Top 10:2025.** Se refuerza el peso de la **mala configuración** y aparecen con más protagonismo los **fallos en la cadena de suministro de software** (*Software Supply Chain Failures*) y la **gestión incorrecta de condiciones excepcionales** (errores no controlados que dejan el sistema en estado inseguro); SSRF se integra dentro del control de acceso. Consulta la lista oficial vigente en <https://owasp.org/Top10/>.

### Inyección SQL explicada para defensores

```php
// ❌ Vulnerable: la entrada del usuario se pega dentro de la consulta
$sql = "SELECT * FROM usuarios WHERE email = '" . $_POST['email'] . "'";
// Si el atacante escribe:  ' OR '1'='1' --
// la consulta queda:  SELECT * FROM usuarios WHERE email = '' OR '1'='1' --'
// → devuelve TODOS los usuarios

// ✅ Seguro: consulta parametrizada (la entrada nunca se interpreta como SQL)
$stmt = $pdo->prepare("SELECT * FROM usuarios WHERE email = ?");
$stmt->execute([$_POST['email']]);
```

> 💡 **Analogía.** La inyección es como un formulario en papel donde pone «Nombre: ____» y alguien escribe «Juan. Y además, dale a este señor la llave de la caja fuerte». Si el empleado ejecuta literalmente todo lo que lee, tienes un problema. La consulta parametrizada es un empleado que sabe que lo que hay en la casilla «Nombre» **es solo un nombre**, diga lo que diga.

### XSS (*Cross-Site Scripting*)

El atacante consigue que la web muestre a otros usuarios **un script suyo**, que se ejecuta en sus navegadores (robo de sesión, acciones en su nombre). Tipos: **reflejado** (en un enlace), **almacenado** (en un comentario guardado), **basado en DOM**.

Mitigación: **codificar la salida** según el contexto (HTML, atributo, JS, URL), frameworks que escapan por defecto (React, Angular), **Content Security Policy (CSP)**, cookies `HttpOnly`.

---

## 17.2 Defensas para aplicaciones web

### Cabeceras de seguridad HTTP

| Cabecera | Ejemplo | Protege de |
|---|---|---|
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` | Degradación a HTTP, SSL stripping |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'` | XSS, inyección de contenido, clickjacking |
| `X-Content-Type-Options` | `nosniff` | Interpretación de ficheros como otro tipo |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Fugas de URLs |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | Uso de APIs del navegador |
| `Cross-Origin-Opener-Policy` / `-Resource-Policy` | `same-origin` | Ataques entre orígenes |
| Cookies | `Set-Cookie: sid=…; Secure; HttpOnly; SameSite=Lax` | Robo de cookies, CSRF |

```nginx
# Nginx: cabeceras de seguridad básicas
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
server_tokens off;                     # no revelar la versión
```

```bash
$ curl -sI https://www.ejemplo.com | grep -iE "strict-transport|content-security|x-content-type|set-cookie"
```

Herramientas: **Mozilla Observatory**, **securityheaders.com**.

### WAF (*Web Application Firewall*)

Un **WAF** inspecciona el tráfico HTTP(S) y bloquea patrones de ataque (inyección, XSS, *path traversal*, escáneres, bots). Opciones: **ModSecurity/Coraza** con el **OWASP Core Rule Set (CRS)** (open source), WAF en la nube (**Cloudflare**, **AWS WAF**, **Azure WAF**/Front Door, **Akamai**, **Imperva**, **F5**).

> ⚠️ Un WAF es una **capa más**, no sustituye a programar bien. Empieza en **modo detección**, ajusta los falsos positivos (el CRS tiene *paranoia levels* 1–4) y pasa a **bloqueo**. Sus logs son muy valiosos para el SOC.

### APIs

Hoy la mayoría de las aplicaciones son **APIs** (REST, GraphQL) consumidas por webs y móviles. Riesgos propios en el **OWASP API Security Top 10 (2023)**: autorización rota a nivel de objeto (**BOLA**), autenticación rota, exposición excesiva de propiedades, consumo de recursos sin límite, autorización a nivel de función, abuso de flujos de negocio, SSRF, mala configuración, inventario deficiente (APIs «zombi»), consumo inseguro de APIs de terceros.

Defensas: **pasarela de API** (autenticación OAuth2/OIDC, limitación de tasa, validación de esquema), inventario de APIs, pruebas de autorización por objeto, logs detallados.

---

## 17.3 Detectar ataques web en los logs

Formato típico (*combined*) de Nginx/Apache:

```
203.0.113.77 - - [07/Dec/2026:12:44:03 +0100] "GET /productos.php?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20- HTTP/1.1" 200 4521 "-" "sqlmap/1.8.11#stable (https://sqlmap.org)"
└ IP cliente         └ fecha                     └ método y URL (con la inyección codificada)                                      └ estado └ bytes  └ User-Agent
```

```bash
# Decodificar URLs para leerlas (python)
$ python3 -c "import sys,urllib.parse; print(urllib.parse.unquote(sys.argv[1]))" "id=1%27%20UNION%20SELECT%20username"
id=1' UNION SELECT username

# Patrones de ataque más comunes
$ grep -Eai "union(%20|\+|\s)+select|sleep\(|benchmark\(|information_schema|' or '1'='1" access.log   # SQLi
$ grep -Eai "<script|%3cscript|onerror=|javascript:" access.log                                     # XSS
$ grep -Eai "\.\./|%2e%2e%2f|/etc/passwd|win\.ini|boot\.ini" access.log                              # Path traversal / LFI
$ grep -Eai "\$\{jndi:|%24%7bjndi" access.log                                                        # Log4Shell
$ grep -Eai "cmd=|exec=|;(id|whoami|uname)|\|\s*(sh|bash)|wget |curl " access.log                    # Inyección de comandos
$ grep -Eai "/\.git/|/\.env|wp-config|/phpmyadmin|/server-status|/actuator" access.log               # Búsqueda de ficheros sensibles
# Escáneres por User-Agent
$ awk -F'"' '{print $6}' access.log | grep -Eai "sqlmap|nikto|nuclei|wpscan|dirbuster|gobuster|ffuf|zgrab|masscan" | sort | uniq -c
```

![Buscando ataques en el access.log](capturas/web-logs-ataques.svg)

> 📌 **Clave — ¿tuvo éxito?** No basta con ver el intento; el analista debe determinar si **funcionó**. Pistas: código de estado (200 vs. 403/500), **tamaño de respuesta** anormalmente grande (volcado de datos), peticiones posteriores desde la misma IP a rutas nuevas (por ejemplo, a una *webshell* recién subida: `/uploads/img.php?cmd=…`), procesos hijos del servidor web en el EDR (cap. 8, regla Falco).

### Webshells

Una **webshell** es un script (PHP, ASPX, JSP) que el atacante sube al servidor web para ejecutar comandos a través de peticiones HTTP (T1505.003). Detección:

- Ficheros nuevos o modificados en directorios web (FIM, cap. 8).
- Peticiones `POST` a ficheros que normalmente no reciben POST, o a ficheros en `/uploads/`.
- Procesos `cmd.exe`/`powershell.exe`/`sh` hijos de `w3wp.exe`/`httpd`/`php-fpm`/`java`.
- Funciones peligrosas en el código: `eval(`, `assert(`, `system(`, `passthru(`, `base64_decode(`, `Runtime.getRuntime().exec`.
- Reglas **YARA** de webshells (cap. 31).

```bash
$ find /var/www -type f -name "*.php" -newermt "-3 days" -ls
$ grep -RlE "eval\(|base64_decode\(|system\(|passthru\(|shell_exec\(|assert\(" /var/www/ --include=*.php
```

---

## Parte B — Correo electrónico y phishing

## 17.4 Cómo viaja un correo

```mermaid
sequenceDiagram
    participant A as ✍️ Ana (ana@origen.com)
    participant MSA as Servidor de envío<br/>de origen.com
    participant DNS as DNS
    participant MX as Servidor MX de destino.es<br/>(pasarela de seguridad)
    participant B as 📥 Buzón de Bruno
    A->>MSA: Envío autenticado (SMTP 587 + TLS)
    MSA->>DNS: ¿MX de destino.es?
    DNS-->>MSA: mx1.destino.es
    MSA->>MX: SMTP 25 (STARTTLS): MAIL FROM / RCPT TO / DATA
    MX->>DNS: Comprueba SPF, DKIM, DMARC de origen.com
    MX->>MX: Antispam, antimalware, sandbox, reputación
    MX->>B: Entrega (o cuarentena)
```

Dos «remitentes» distintos (clave para entender la suplantación):

| Campo | Dónde | Lo ve el usuario | Lo valida |
|---|---|---|---|
| **Envelope From** (`MAIL FROM`, *Return-Path*) | Conversación SMTP | No (normalmente) | **SPF** |
| **Header From** (`From:`) | Cabeceras del mensaje | **Sí** | **DMARC** (exige alineación con SPF o DKIM) |

> 💡 **Analogía.** El *Envelope From* es el **remite del sobre**; el *Header From* es la **firma de la carta** de dentro. Antes de DMARC, nadie comprobaba que la firma de la carta coincidiera con el remite del sobre: cualquiera podía meter una carta firmada «Tu banco» en un sobre suyo.

---

## 17.5 SPF, DKIM y DMARC

### SPF (*Sender Policy Framework*)

Un registro **TXT** en el DNS del dominio que dice **qué servidores pueden enviar correo** en su nombre.

```
ejemplo.es.  TXT  "v=spf1 ip4:203.0.113.10 include:spf.protection.outlook.com include:_spf.google.com -all"
```

| Mecanismo | Significado |
|---|---|
| `ip4:`, `ip6:` | IPs autorizadas |
| `include:` | Autorizar los servidores de un proveedor (Microsoft 365, Google, Mailchimp…) |
| `a`, `mx` | Las IPs del registro A o MX del dominio |
| `-all` | **Fallo duro**: el resto NO está autorizado (recomendado) |
| `~all` | Fallo suave (marcar, no rechazar) |
| `?all` / `+all` | Neutral / todo permitido (**¡nunca `+all`!**) |

Límite: **máximo 10 consultas DNS** (`include`, `a`, `mx`…); superarlo produce `permerror`.

### DKIM (*DomainKeys Identified Mail*)

El servidor emisor **firma** cada correo (algunas cabeceras y el cuerpo) con una clave privada; la clave pública se publica en el DNS bajo un **selector**:

```
selector1._domainkey.ejemplo.es.  TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqh..."
```

El receptor verifica la firma (cabecera `DKIM-Signature: … d=ejemplo.es; s=selector1; …`). Garantiza que el mensaje **no se modificó** y que lo autorizó el dominio `d=`.

### DMARC

**DMARC** une SPF y DKIM con el dominio que ve el usuario (**alineación**) y dice al receptor **qué hacer** si falla, además de pedir **informes**.

```
_dmarc.ejemplo.es.  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc-informes@ejemplo.es; adkim=s; aspf=s; pct=100"
```

| Etiqueta | Significado |
|---|---|
| `p=none` | Solo monitorizar (fase inicial) |
| `p=quarantine` | Enviar a spam/cuarentena si falla |
| `p=reject` | **Rechazar** (objetivo final) |
| `rua=` | Dirección para informes agregados (XML diarios) |
| `adkim`/`aspf` | Alineación estricta (`s`) o relajada (`r`) |
| `sp=` | Política para subdominios |

```mermaid
flowchart LR
    M[📨 Correo con From: banco.es] --> S{SPF pasa<br/>y alinea?}
    M --> D{DKIM pasa<br/>y alinea?}
    S -->|sí| OK[✅ DMARC pasa]
    D -->|sí| OK
    S -->|no| X{¿Y DKIM?}
    D -->|no| X
    X -->|ninguno| P[❌ DMARC falla →<br/>aplicar p=none / quarantine / reject]
```

> 📌 **Clave.** Desde 2024, **Google y Yahoo exigen** SPF, DKIM y DMARC a los remitentes masivos (y Microsoft lo exige desde 2025 para Outlook.com). El camino recomendado: `p=none` + análisis de informes (herramientas como DMARCian, Valimail, EasyDMARC, Postmark, o *parsedmarc* open source) → autorizar todos los emisores legítimos → `quarantine` → **`reject`**. No olvides los **dominios que no envían correo**: publica `v=spf1 -all` y `p=reject` para que nadie los suplante.

### Otras protecciones

| Estándar | Función |
|---|---|
| **MTA-STS** y **TLS-RPT** | Obligar a que el correo **hacia** tu dominio viaje cifrado con TLS válido, e informes de fallos |
| **DANE** (con DNSSEC) | Alternativa a MTA-STS para fijar certificados vía DNS |
| **BIMI** | Mostrar el logotipo de la marca en clientes compatibles (requiere DMARC en `quarantine`/`reject`) |
| **ARC** | Conserva los resultados de autenticación a través de reenvíos y listas de correo |

```bash
$ dig +short TXT ejemplo.es | grep spf
$ dig +short TXT _dmarc.ejemplo.es
$ dig +short TXT selector1._domainkey.ejemplo.es
$ dig +short TXT _mta-sts.ejemplo.es
```

---

## 17.6 Analizar un correo de phishing paso a paso

Es una de las tareas más frecuentes de un analista N1. Método:

![Anatomía de un correo de phishing](img/anatomia-phishing.svg)

### Paso 1: obtener el original

Nunca analices solo lo que ves en Outlook: descarga el mensaje **completo** (`.eml` / «Ver original» / «Ver código fuente») con todas las cabeceras.

### Paso 2: leer las cabeceras (de abajo arriba)

```
Return-Path: <bounce@mail-secure-notify.top>
Received: from mail-secure-notify.top (unknown [198.51.100.23])
        by mx1.empresa.es (Postfix) with ESMTPS id 4R7k2;
        Mon, 7 Dec 2026 08:12:44 +0100
Authentication-Results: mx1.empresa.es;
        spf=pass smtp.mailfrom=mail-secure-notify.top;
        dkim=none;
        dmarc=fail (p=reject) header.from=banco-ejemplo.es
From: "Banco Ejemplo - Seguridad" <seguridad@banco-ejemplo.es>
Reply-To: soporte.banco.ejemplo@gmail.com
Subject: URGENTE: Actividad sospechosa en su cuenta - verificación requerida
Message-ID: <20261207071244.3f1a@mail-secure-notify.top>
X-Mailer: PHPMailer 6.9.1
```

| Señal | Interpretación |
|---|---|
| `Received` desde `198.51.100.23` / `mail-secure-notify.top` | El servidor real de envío no tiene nada que ver con el banco |
| `spf=pass smtp.mailfrom=mail-secure-notify.top` | SPF pasa… **para el dominio del atacante** (no alinea con el `From`) |
| `dkim=none` | Sin firma |
| `dmarc=fail (p=reject) header.from=banco-ejemplo.es` | **Suplantación**: el banco publica `reject`; este correo debió rechazarse (¿por qué llegó? revisa la configuración de tu pasarela) |
| `Reply-To` a Gmail | Las respuestas irían al atacante |
| Asunto con **urgencia** | Ingeniería social |
| `X-Mailer: PHPMailer` | Envío desde un script, no desde la infraestructura del banco |
| `Message-ID` del dominio del atacante | Coherente con el origen real |

Herramientas: **Microsoft Message Header Analyzer**, **Google Admin Toolbox Messageheader**, **MXToolbox Header Analyzer**.

### Paso 3: analizar enlaces (sin hacer clic)

- Extrae las URL reales (el texto visible puede mentir: `<a href="https://banco-ejemplo.es.verificar-cuenta.top/login">www.banco-ejemplo.es</a>`).
- Fíjate en el **dominio registrado real** (lo que hay justo antes del TLD: `verificar-cuenta.top`), **homógrafos** (`bancо-ejemplo.es` con una «о» cirílica, *punycode* `xn--`), acortadores, redirecciones.
- Comprueba la **reputación** y la **edad del dominio** (`whois`), certificados en **crt.sh**.
- Abre la URL solo en **entornos seguros**: **urlscan.io**, **any.run**, **Joe Sandbox**, navegador aislado (sin introducir credenciales reales).

> ⚠️ Cuidado con la **privacidad y la OPSEC**: subir una URL o fichero a servicios públicos (VirusTotal, urlscan público) puede **alertar al atacante** o exponer datos de la empresa (por ejemplo, una URL con el correo de la víctima codificado). Usa modos privados o herramientas internas cuando proceda.

### Paso 4: analizar adjuntos

- Calcula el **hash** y búscalo en VirusTotal (sin subir el fichero si es sensible).
- Identifica el **tipo real** (`file`, cap. 2): `.pdf.exe`, `.iso`, `.img`, `.lnk`, `.html` (*HTML smuggling*), `.one`, `.svg` con scripts, documentos con macros, `.zip` con contraseña.
- Herramientas: **oletools** (`olevba` para macros, `oleid`), **pdfid/pdf-parser**, ejecución en **sandbox** (cap. 31).

```bash
$ olevba factura.docm            # extrae y analiza las macros VBA
$ oleid factura.docm             # indicadores de riesgo
$ pdfid sospechoso.pdf           # /JavaScript, /OpenAction, /Launch…
```

### Paso 5: determinar el alcance y responder

1. **¿Quién más lo recibió?** Busca por remitente, asunto, URL o hash en la consola de correo (Microsoft Defender *Threat Explorer*, Google *Security investigation tool*) o en los logs de la pasarela.
2. **¿Alguien hizo clic o abrió el adjunto?** Logs del proxy/DNS (¿alguien resolvió el dominio?), telemetría del EDR, logs de *Safe Links*.
3. **Contener:** purgar el correo de todos los buzones (*soft/hard delete*), bloquear remitente/dominio/URL/hash, bloquear el dominio en proxy/DNS.
4. **Si alguien introdujo credenciales:** **resetear contraseña**, **revocar sesiones y tokens** (¡importante con phishing AiTM!), revisar MFA registrados, reglas de buzón creadas, accesos recientes.
5. **Documentar** y **avisar** a los usuarios (y agradecer a quien lo reportó).

```powershell
# Microsoft 365 (Exchange Online / Purview): buscar y purgar un correo malicioso
PS C:\> Connect-IPPSSession
PS C:\> New-ComplianceSearch -Name "Phish-INC-0412" -ExchangeLocation All `
          -ContentMatchQuery 'subject:"Actividad sospechosa en su cuenta" AND from:seguridad@banco-ejemplo.es'
PS C:\> Start-ComplianceSearch -Identity "Phish-INC-0412"
PS C:\> New-ComplianceSearchAction -SearchName "Phish-INC-0412" -Purge -PurgeType SoftDelete
```

---

## 17.7 Proteger el correo corporativo

| Capa | Medidas |
|---|---|
| **Pasarela / filtrado** | Antispam, reputación, antimalware, **sandbox** de adjuntos, **reescritura y comprobación de URL en el clic** (*Safe Links*), bloqueo de tipos de fichero peligrosos (`.exe`, `.js`, `.vbs`, `.hta`, `.iso`, `.img`, `.lnk`, `.one`…), análisis de QR |
| **Autenticación** | SPF/DKIM/DMARC propios en `reject`; **respetar** el DMARC de los demás; MTA-STS |
| **Anti-suplantación** | Protección de suplantación de **usuarios VIP** y **dominios** parecidos (*lookalike*); etiqueta **[EXTERNO]** en correos de fuera; avisos de «primer contacto» |
| **Anti-BEC** | Detección de cambios de cuenta bancaria, reglas de reenvío automático externo **bloqueadas** por defecto, alertas de reglas de buzón sospechosas |
| **Identidad** | **MFA resistente a phishing** (FIDO2/passkeys), acceso condicional, protección de tokens (cap. 20) |
| **Usuarios** | **Botón «Reportar phishing»** integrado, respuesta rápida, formación y simulaciones |
| **Respuesta** | *Playbooks* de phishing automatizados (SOAR): extraer IOCs, buscar, purgar, bloquear (cap. 28) |

---

## 17.8 Concienciación que funciona

> 📌 **Clave.** El objetivo de la concienciación no es que nadie haga clic nunca (imposible), sino aumentar la **tasa de reporte** y reducir el **tiempo hasta el reporte**. Un phishing reportado a los 3 minutos por el primer usuario permite purgarlo antes de que los demás lo abran.

Buenas prácticas:

- **Micro-formaciones** frecuentes y breves, mejor que un curso anual de dos horas.
- **Simulaciones** realistas y variadas (enlace, adjunto, QR, MFA, BEC, *vishing*), adaptadas al puesto.
- **Sin castigos ni humillaciones**: feedback inmediato y amable («esto es lo que deberías haber notado»).
- Métricas: tasa de clic, tasa de envío de credenciales, **tasa de reporte**, tiempo de reporte; por departamento.
- Contenido específico para **finanzas** (BEC), **RR. HH.** (currículos con malware), **directivos** (*whaling*, *deepfakes*), **soporte técnico** (verificación de identidad).
- **Reglas sencillas**: «Si te mete prisa o te pide dinero, credenciales o cambiar un IBAN: verifica por otro canal».

## 17.9 Práctica integrada

> 🧪 **Práctica 17.1 — Ataque y defensa web.** Despliega **DVWA** u **OWASP Juice Shop** en tu laboratorio (Docker) detrás de **Nginx + ModSecurity con OWASP CRS** en modo detección. Ejecuta algunos ataques básicos (inyección SQL de DVWA, XSS) y analiza: logs de acceso, *audit log* de ModSecurity, alertas en Wazuh. Pasa el WAF a modo bloqueo y repite.

> 🧪 **Práctica 17.2 — Configura tu dominio.** Si tienes un dominio propio (o crea uno barato para el laboratorio), configura SPF, DKIM (con tu proveedor de correo) y DMARC en `p=none` con `rua`. Analiza los informes con **parsedmarc** al cabo de una semana y sube a `reject`.

> 🧪 **Práctica 17.3 — Analista de phishing.** Usa los retos de phishing de **Blue Team Labs Online** o **LetsDefend**, o los correos de ejemplo de la web complementaria. Para cada uno, rellena esta plantilla:
>
> | Campo | Valor |
> |---|---|
> | Remitente visible / real | |
> | IP y servidor de origen | |
> | SPF / DKIM / DMARC | |
> | URLs (defanged: `hxxps://dominio[.]top`) | |
> | Adjuntos (nombre, tipo real, SHA-256) | |
> | Técnicas ATT&CK | T1566.001 / T1566.002 … |
> | Veredicto | Phishing / spam / legítimo |
> | Acciones | Purgar, bloquear, resetear… |

## Resumen

- **OWASP Top 10**: control de acceso, criptografía, **inyección**, diseño, configuración, componentes vulnerables, autenticación, integridad, registro, SSRF.
- Defensas web: código seguro (consultas parametrizadas, codificación de salida), **cabeceras de seguridad**, **WAF** con OWASP CRS, pasarela de API, logs útiles.
- En los logs, busca patrones de SQLi, XSS, traversal, Log4Shell, escáneres y **determina si el ataque tuvo éxito**; vigila **webshells**.
- Correo: *Envelope From* vs. *Header From*; **SPF** (quién envía), **DKIM** (firma), **DMARC** (alineación + política + informes) hasta `p=reject`; MTA-STS.
- Análisis de phishing: cabeceras → enlaces → adjuntos → alcance → respuesta (purgar, bloquear, **revocar sesiones**).
- Concienciación: medir y premiar el **reporte**.

## Autoevaluación

1. ¿Qué es un IDOR y en qué categoría del Top 10 encaja?
2. ¿Por qué las consultas parametrizadas evitan la inyección SQL?
3. ¿Qué cabecera mitiga el XSS de forma más amplia?
4. Un correo tiene `spf=pass` pero `dmarc=fail`. ¿Cómo es posible?
5. ¿Qué hace la etiqueta `rua` de DMARC?
6. Un usuario introdujo su contraseña en una web de phishing AiTM. ¿Basta con cambiar la contraseña?
7. ¿Qué métrica es más importante en un programa de concienciación?

<details>
<summary><strong>Soluciones</strong></summary>

1. *Insecure Direct Object Reference*: acceder a objetos de otros cambiando un identificador; es **A01 Control de acceso roto**.
2. Porque la consulta y los datos viajan por separado: la entrada del usuario nunca se interpreta como parte del código SQL.
3. **Content-Security-Policy**.
4. Porque SPF pasa para el dominio del *Envelope From* (el del atacante), que **no está alineado** con el dominio del `From:` visible; y no hay DKIM válido alineado.
5. Indica a dónde enviar los **informes agregados** de DMARC (quién envía en nombre del dominio y con qué resultados).
6. No: el atacante robó la **cookie/token de sesión**. Hay que **revocar las sesiones y tokens**, revisar métodos MFA registrados, reglas de buzón y accesos, además de cambiar la contraseña.
7. La **tasa de reporte** (y el tiempo hasta el primer reporte).
</details>

## Referencias

- OWASP Top 10: <https://owasp.org/Top10/> · OWASP API Security Top 10 (2023) · OWASP Cheat Sheet Series.
- OWASP Core Rule Set: <https://coreruleset.org>
- RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8461 (MTA-STS).
- M3AAWG, *Best Practices* de correo.
- INCIBE, guías de phishing y de correo para empresas; CCN-STIC 814 (correo electrónico).
- Microsoft Learn, *Defender for Office 365 – investigación y respuesta*.
