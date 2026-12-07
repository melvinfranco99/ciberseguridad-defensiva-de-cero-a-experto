# Capítulo 4. Criptografía práctica

**Nivel:** 🟢 Principiante → 🟡 Intermedio · **Tiempo estimado:** 6 horas · **Certificaciones relacionadas:** Security+ (dominio 1), CISSP (dominio 3), ISC2 CC

## Lo que aprenderás

- Para qué sirve la criptografía y qué **no** puede hacer.
- **Hash**: la huella digital de los datos. MD5, SHA-1, SHA-256 y por qué las contraseñas se guardan con funciones especiales (bcrypt, Argon2).
- **Cifrado simétrico** (AES, ChaCha20) y **asimétrico** (RSA, curvas elípticas).
- **Firmas digitales**, **certificados**, **PKI** y cómo funciona **TLS**.
- Cifrado **en reposo, en tránsito y en uso**; gestión de **claves** (KMS, HSM).
- Errores típicos que encontrarás en auditorías y cómo detectarlos con comandos.
- El horizonte de la **criptografía poscuántica**.

> 📌 **Clave.** No necesitas saber matemáticas para usar bien la criptografía. Necesitas saber **qué herramienta resuelve qué problema**, cuáles están rotas y cómo **comprobar** que se usan correctamente.

---

## 4.1 Los cuatro problemas que resuelve la criptografía

| Necesidad | Pregunta | Herramienta criptográfica |
|---|---|---|
| **Confidencialidad** | ¿Puede leerlo alguien más? | **Cifrado** (simétrico / asimétrico) |
| **Integridad** | ¿Ha cambiado por el camino? | **Hash**, **HMAC** |
| **Autenticidad** | ¿Viene de quien dice? | **HMAC**, **firma digital**, certificados |
| **No repudio** | ¿Puede negar que lo envió? | **Firma digital** (solo el firmante tiene la clave privada) |

> ⚠️ **Cuidado.** La criptografía protege datos, **no** sistemas comprometidos. Si el atacante controla tu equipo, puede leer los datos **antes** de que se cifren o **después** de descifrarlos. Por eso el cifrado es una capa más de la defensa en profundidad, no la solución a todo.

---

## 4.2 Funciones hash: la huella dactilar de los datos

Una **función hash** toma cualquier dato (una palabra o un disco de 2 TB) y produce un resumen de **longitud fija**. Propiedades:

1. **Determinista:** el mismo dato produce siempre el mismo hash.
2. **Efecto avalancha:** cambiar un solo bit cambia el hash por completo.
3. **Unidireccional:** a partir del hash no se puede obtener el dato original.
4. **Resistente a colisiones:** es inviable encontrar dos datos distintos con el mismo hash.

> 💡 **Analogía.** Un hash es como la **huella dactilar** de un fichero: identifica de forma única a su dueño, ocupa muy poco, y a partir de la huella no puedes reconstruir a la persona.

```bash
$ echo -n "Hola" | sha256sum
$ echo -n "hola" | sha256sum
```

![Efecto avalancha: una letra cambia todo el hash](capturas/hash-avalancha.svg)

### Algoritmos

| Algoritmo | Longitud | Estado | Uso que verás |
|---|---|---|---|
| **MD5** | 128 bits (32 hex) | ❌ **Roto** (colisiones fáciles desde 2004) | Aún como identificador de muestras de malware; **nunca** para seguridad |
| **SHA-1** | 160 bits (40 hex) | ❌ **Roto** (colisión práctica *SHAttered*, 2017) | Git (migrando), sistemas antiguos |
| **SHA-256 / SHA-512** (familia SHA-2) | 256 / 512 bits | ✅ Seguro | Estándar actual: IOCs, certificados, integridad, blockchain |
| **SHA-3** | Variable | ✅ Seguro | Alternativa con diseño distinto |
| **BLAKE2 / BLAKE3** | Variable | ✅ Seguro y muy rápido | Software moderno |

### Usos del hash en el trabajo defensivo

- **Identificar ficheros** (IOCs): «el malware tiene SHA-256 `9f2c…`». Lo buscas en VirusTotal, en el EDR o en el SIEM.
- **Integridad de evidencias forenses:** calculas el hash al adquirir la imagen del disco; si coincide después, nadie la ha alterado (cap. 29).
- **Integridad de descargas:** comparar con el hash publicado por el fabricante.
- **Monitorización de integridad de ficheros (FIM):** Wazuh, AIDE o Tripwire guardan hashes de ficheros críticos y alertan si cambian.
- **Almacenar contraseñas** (con matices, ver abajo).

```bash
$ sha256sum ubuntu-24.04-live-server-amd64.iso
$ sha256sum -c SHA256SUMS 2>/dev/null | grep OK
```
```powershell
PS C:\> Get-FileHash .\setup.exe -Algorithm SHA256
```

> ⚠️ **Cuidado con los hashes de malware.** Un atacante puede cambiar un solo byte de su malware y obtener un hash totalmente nuevo. Por eso los hashes son IOCs muy **frágiles** (base de la «Pirámide del Dolor», cap. 30). Existen hashes «difusos» como **ssdeep** o **TLSH**, que detectan ficheros *parecidos*, e **imphash**, que agrupa ejecutables por las funciones que importan.

### Hash de contraseñas: no vale cualquier hash

Los sistemas no deberían guardar tu contraseña, sino su hash. Al iniciar sesión, calculan el hash de lo que escribes y lo comparan. Pero si un atacante roba la base de datos de hashes, puede intentar **adivinar** contraseñas probando millones por segundo (con GPU, miles de millones con hashes rápidos como MD5).

Contramedidas:

- **Sal** (*salt*): un valor aleatorio distinto por usuario que se mezcla con la contraseña. Evita que dos usuarios con la misma contraseña tengan el mismo hash y anula las **tablas arcoíris** (hashes precalculados).
- **Funciones lentas a propósito** (*key stretching*): **bcrypt**, **scrypt**, **PBKDF2**, **Argon2id** (la recomendada hoy por OWASP). Hacen que cada intento cueste mucho tiempo y memoria.

| Cómo se guarda | Tiempo para probar 1.000 millones de contraseñas con una GPU moderna | Veredicto |
|---|---|---|
| Texto plano | 0 (ya la tienes) | 😱 |
| MD5 sin sal | Segundos | ❌ |
| SHA-256 sin sal | Segundos–minutos | ❌ |
| NTLM (Windows) | Segundos | ❌ (por eso proteger los hashes NTLM es vital, cap. 12) |
| bcrypt (coste 12) | Años | ✅ |
| Argon2id (parámetros recomendados) | Años y mucha memoria | ✅ |

En Linux, el fichero `/etc/shadow` guarda los hashes. El prefijo indica el algoritmo:

```
analista:$y$j9T$Hk2…$8sP…:20064:0:99999:7:::
         └┬┘ └─sal─┘ └hash┘
          $y$ = yescrypt (moderno, por defecto en Debian/Ubuntu recientes)
          $6$ = SHA-512-crypt   $5$ = SHA-256-crypt   $2b$ = bcrypt   $1$ = MD5-crypt (obsoleto)
```

> 🛡️ **Defensa.** La mejor defensa ante el robo de hashes es que las contraseñas sean **largas** (frases de contraseña de 14+ caracteres), **únicas** y que exista **MFA**, de modo que aunque se descubra la contraseña no baste para entrar.

### HMAC

Un **HMAC** es un hash calculado con una **clave secreta**. Garantiza integridad **y** autenticidad: solo quien conoce la clave puede generar un HMAC válido. Se usa en APIs (firmar peticiones), tokens JWT (HS256), cookies de sesión, protocolos como TLS e IPsec.

---

## 4.3 Cifrado simétrico: una sola llave

En el **cifrado simétrico** se usa **la misma clave** para cifrar y descifrar.

> 💡 **Analogía.** Una caja fuerte con **una llave**: quien tenga una copia puede abrirla y cerrarla. Es rápida y cómoda, pero ¿cómo le haces llegar una copia de la llave a alguien que está en otro país sin que nadie la copie por el camino? Ese es el **problema de la distribución de claves**.

| Algoritmo | Estado | Notas |
|---|---|---|
| **AES** (128/192/256 bits) | ✅ Estándar mundial | Aceleración por hardware (AES-NI). Usado en TLS, BitLocker, LUKS, Wi-Fi WPA2/3… |
| **ChaCha20** (con Poly1305) | ✅ Moderno | Muy rápido en móviles sin AES-NI; usado en TLS 1.3, WireGuard, SSH |
| **3DES** | ❌ Obsoleto | Retirado por NIST |
| **DES**, **RC4** | ❌ Roto | RC4 aún aparece en Kerberos antiguo (cap. 12) — debe deshabilitarse |

### Modos de operación

AES cifra bloques de 16 bytes. Para cifrar mensajes largos se usa un **modo**:

| Modo | Estado | Comentario |
|---|---|---|
| **ECB** | ❌ Nunca | Bloques iguales producen cifrados iguales: se ven los patrones (el famoso «pingüino de Linux» cifrado en ECB sigue viéndose) |
| **CBC** | ⚠️ Aceptable con cuidado | Necesita IV aleatorio y un MAC aparte; vulnerable a *padding oracle* si se implementa mal |
| **GCM** | ✅ Recomendado | **Cifrado autenticado (AEAD)**: cifra y garantiza integridad a la vez |
| **ChaCha20-Poly1305** | ✅ Recomendado | AEAD |
| **XTS** | ✅ Para discos | BitLocker, FileVault, LUKS |

```bash
# Cifrar y descifrar un fichero con AES-256 (contraseña derivada con PBKDF2)
$ openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -in secreto.txt -out secreto.enc
$ openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in secreto.enc -out secreto.txt

# Herramienta moderna y sencilla: age
$ age -p -o informe.pdf.age informe.pdf
```

---

## 4.4 Cifrado asimétrico: el candado abierto

El **cifrado asimétrico** (o de **clave pública**) usa **un par de claves** matemáticamente relacionadas:

- **Clave pública:** se puede dar a todo el mundo.
- **Clave privada:** solo la tiene su dueño. **Nunca** se comparte.

Lo que se cifra con una solo se descifra con la otra.

> 💡 **Analogía del candado.** Repartes por el mundo **candados abiertos** (tu clave pública). Cualquiera puede meter un mensaje en una caja y **cerrarla con tu candado**, pero solo tú tienes **la llave** (tu clave privada) para abrirla. Ni siquiera quien la cerró puede volver a abrirla.

![Cifrado simétrico vs. asimétrico](img/simetrico-asimetrico.svg)

| Algoritmo | Basado en | Tamaño recomendado hoy | Uso |
|---|---|---|---|
| **RSA** | Factorizar números enormes | ≥ 3072 bits (2048 aún aceptado) | Certificados, firmas, intercambio de claves (antiguo) |
| **ECDSA / ECDH** | Curvas elípticas | P-256 / P-384 | TLS, certificados modernos |
| **Ed25519 / X25519** | Curva 25519 | 256 bits | SSH, firmas, TLS 1.3, Signal, WireGuard |

| | Simétrico | Asimétrico |
|---|---|---|
| Claves | Una compartida | Par pública/privada |
| Velocidad | Muy rápido | Lento (100–1000 veces más) |
| Problema | Distribuir la clave | Confiar en que la clave pública es de quien dice (→ **certificados**) |
| Uso real | Cifrar los datos | Intercambiar la clave simétrica y firmar |

> 📌 **Clave — criptografía híbrida.** En la práctica se combinan: con criptografía asimétrica se **acuerda una clave simétrica** de sesión, y con esa clave simétrica (AES/ChaCha20) se cifran los datos. Así funcionan TLS, SSH, PGP, Signal…

### Intercambio de claves Diffie-Hellman

**Diffie-Hellman (DH)** y su versión con curvas elípticas (**ECDH**) permiten que dos partes acuerden una clave secreta **hablando en público**, sin que quien escuche pueda calcularla.

> 💡 **Analogía de las pinturas.** Ana y Bruno acuerdan en público un color base (amarillo). Cada uno elige un color secreto (Ana rojo, Bruno azul), lo mezcla con el amarillo y se envían las mezclas en público. Cada uno añade su color secreto a la mezcla recibida: ambos obtienen el mismo color final (amarillo + rojo + azul). Quien escuchó solo vio amarillo, naranja y verde, y separar una mezcla de pintura es «imposible».

Si las claves DH se generan nuevas en cada sesión (**ECDHE**, la *E* de *ephemeral*), se obtiene **secreto perfecto hacia adelante** (*Perfect Forward Secrecy*, PFS): aunque mañana roben la clave privada del servidor, no podrán descifrar el tráfico grabado hoy. TLS 1.3 lo hace obligatorio.

---

## 4.5 Firmas digitales

Una **firma digital** demuestra **quién** firmó algo y que **no ha cambiado** desde entonces:

1. El firmante calcula el **hash** del documento.
2. Lo **cifra con su clave privada** → esa es la firma.
3. Cualquiera puede verificar: descifra la firma con la **clave pública** del firmante y compara con el hash del documento recibido.

```mermaid
flowchart LR
    subgraph Firmar
    D1[📄 Documento] --> H1[SHA-256] --> F[🔏 Cifrar hash con<br/>clave PRIVADA] --> S[Firma]
    end
    subgraph Verificar
    D2[📄 Documento recibido] --> H2[SHA-256] --> C{¿Coinciden?}
    S --> V[🔓 Descifrar firma con<br/>clave PÚBLICA] --> C
    C -->|Sí| OK[✅ Auténtico e íntegro]
    C -->|No| KO[❌ Alterado o falso]
    end
```

Usos en defensa:

- **Firma de código** (*code signing*): Windows comprueba la firma de ejecutables y drivers. Un ejecutable **sin firmar** en `C:\Windows\System32` o un driver firmado con un certificado **robado o revocado** son señales de alarma.
- **Actualizaciones de software:** paquetes `.deb`/`.rpm` firmados con GPG.
- **Correo:** DKIM firma los correos salientes del dominio (cap. 17); S/MIME firma y cifra mensajes.
- **Documentos** con firma electrónica cualificada (eIDAS en la UE).

```powershell
PS C:\> Get-AuthenticodeSignature C:\Windows\System32\notepad.exe | Format-List Status,SignerCertificate
```
```bash
$ sigcheck -a -h fichero.exe       # Sysinternals (Windows)
$ gpg --verify paquete.tar.gz.sig paquete.tar.gz
```

---

## 4.6 Certificados y PKI: ¿de quién es esta clave pública?

El problema del cifrado asimétrico es: ¿cómo sé que la clave pública que recibo de `mibanco.es` es realmente del banco y no de un atacante en medio? Solución: un tercero de confianza la **certifica**.

Un **certificado digital X.509** es un documento que dice: «la clave pública **X** pertenece a **mibanco.es**», firmado por una **Autoridad de Certificación (CA)** en la que confías.

> 💡 **Analogía.** El certificado es como el **DNI**: tu foto y tu nombre (la clave pública y el dominio), avalados por una autoridad (la Policía = la CA) con elementos difíciles de falsificar (la firma digital de la CA). Te fías del DNI porque te fías de quien lo expide.

### La cadena de confianza

```mermaid
flowchart TB
    R["🏛️ CA raíz<br/>(preinstalada en el sistema/navegador)<br/>autofirmada, guardada offline"] -->|firma| I["🏢 CA intermedia<br/>(emite el día a día)"]
    I -->|firma| L["🌐 Certificado del servidor<br/>CN/SAN = www.mibanco.es<br/>válido 90–398 días"]
    N[Navegador] -. comprueba cadena, fechas,<br/>nombre y revocación .-> L
```

Qué comprueba el navegador (o cualquier cliente TLS):

1. Que el certificado está **firmado** por una CA intermedia, que a su vez lo está por una **raíz de confianza** del almacén del sistema.
2. Que el **nombre** (campo *SAN*, *Subject Alternative Name*) coincide con el dominio visitado.
3. Que está dentro de sus **fechas de validez**.
4. Que **no está revocado** (listas **CRL** u **OCSP**).

Campos de un certificado que debes saber leer:

| Campo | Ejemplo | Para qué |
|---|---|---|
| Subject / CN | `CN=www.mibanco.es` | A quién se emitió |
| **SAN** | `DNS:www.mibanco.es, DNS:mibanco.es` | Nombres válidos (el que de verdad se usa) |
| Issuer | `CN=R11, O=Let's Encrypt` | Quién lo firmó |
| Validity | Not Before / Not After | Fechas |
| Public Key | EC P-256 / RSA 2048 | Clave del titular |
| Key Usage / EKU | *Server Authentication*, *Code Signing* | Para qué se puede usar |
| Serial | `04:1a:…` | Identificador (para revocar) |
| Fingerprint | SHA-256 del certificado | Identificar el certificado |

```bash
$ openssl s_client -connect www.ejemplo.com:443 -servername www.ejemplo.com </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
```

![Inspeccionando un certificado TLS con openssl](capturas/openssl-cert.svg)

### PKI interna de la empresa

Muchas empresas tienen su **propia CA** (en Windows, **Active Directory Certificate Services, AD CS**) para emitir certificados a equipos, usuarios, Wi-Fi 802.1X, VPN… 

> ⚠️ **Cuidado.** AD CS mal configurado es una de las vías **más frecuentes** para convertirse en administrador del dominio (ataques **ESC1–ESC16**, cap. 12). Auditar las plantillas de certificados es tarea obligatoria del defensor de AD.

### Certificate Transparency

Desde 2018, todas las CA públicas deben registrar los certificados que emiten en **logs públicos de Certificate Transparency (CT)**. Como defensor, puedes:

- Vigilar si alguien ha emitido un certificado para **tu dominio** sin tu permiso.
- Detectar dominios de **phishing** que imitan tu marca (`mibanco-seguridad.com`) en cuanto obtienen certificado.

Herramienta web: <https://crt.sh/?q=%25.tudominio.com>

---

## 4.7 TLS: cómo se protege la web

**TLS** (*Transport Layer Security*, sucesor de SSL) crea un canal cifrado y autenticado sobre TCP. Es la «S» de HTTPS, y también protege correo (SMTPS, IMAPS, STARTTLS), LDAPS, VPN SSL, RDP, bases de datos…

### El saludo TLS 1.3 (simplificado)

```mermaid
sequenceDiagram
    participant C as Cliente (navegador)
    participant S as Servidor www.ejemplo.com
    C->>S: ClientHello: versiones, cifrados soportados,<br/>SNI=www.ejemplo.com, clave efímera ECDHE
    S->>C: ServerHello: cifrado elegido + clave efímera ECDHE
    Note over C,S: Ambos calculan la misma clave de sesión (ECDHE)<br/>A partir de aquí, todo va cifrado
    S->>C: Certificado + firma (CertificateVerify) + Finished
    C->>C: Valida cadena, nombre, fechas, revocación
    C->>S: Finished
    C->>S: GET / (cifrado con AES-GCM o ChaCha20)
    S->>C: 200 OK (cifrado)
```

| Versión | Estado |
|---|---|
| SSL 2.0 / 3.0 | ❌ Prohibidos (POODLE…) |
| TLS 1.0 / 1.1 | ❌ Obsoletos (RFC 8996, 2021) |
| **TLS 1.2** | ✅ Aceptable con *cipher suites* modernas (ECDHE + AES-GCM/ChaCha20) |
| **TLS 1.3** | ✅ Recomendado: más rápido, solo algoritmos seguros, PFS obligatorio |

### Qué puede ver un defensor del tráfico TLS (sin descifrarlo)

Aunque el contenido va cifrado, hay **metadatos** muy útiles:

- **SNI** (*Server Name Indication*): el dominio al que se conecta el cliente (salvo con ECH, *Encrypted Client Hello*, que se va extendiendo).
- **Certificado** del servidor (en TLS 1.2 en claro; en 1.3 cifrado).
- **Huellas JA3/JA3S y JA4+**: resumen de cómo «saluda» un cliente o servidor TLS. Un malware concreto suele tener una huella característica distinta a la de los navegadores.
- Tamaños, tiempos y **periodicidad** de las conexiones (el *beaconing* de un C2 suele ser regular: cada 60 s ± *jitter*).

### Problemas de TLS que encontrarás en auditorías

| Hallazgo | Riesgo | Cómo detectarlo |
|---|---|---|
| Certificado caducado o autofirmado | Usuarios acostumbrados a «aceptar el aviso» → MitM fácil | Navegador, `openssl`, escáneres |
| TLS 1.0/1.1 habilitado | Cifrados débiles | `nmap --script ssl-enum-ciphers`, `testssl.sh` |
| Cifrados débiles (RC4, 3DES, NULL, EXPORT) | Descifrado del tráfico | `testssl.sh` |
| Sin HSTS | Ataques de *SSL stripping* | Cabecera `Strict-Transport-Security` |
| Clave privada expuesta (en un repositorio Git, en un backup) | Suplantación del servidor | Escáneres de secretos (cap. 22) |
| Validación de certificados desactivada en scripts (`curl -k`, `verify=False`) | MitM | Revisión de código |

```bash
$ nmap --script ssl-enum-ciphers -p 443 www.ejemplo.com
$ ./testssl.sh https://www.ejemplo.com
```

> 🧪 **Práctica 4.1.** Analiza tu web favorita con <https://www.ssllabs.com/ssltest/> y descarga `testssl.sh` para analizar un servidor de tu laboratorio. Configura después un Nginx solo con TLS 1.2/1.3 y vuelve a medir. Busca la configuración recomendada en <https://ssl-config.mozilla.org> (perfil *Intermediate*).

### Inspección TLS en la empresa

Muchas empresas **descifran** el tráfico web de sus empleados en el proxy o NGFW para inspeccionarlo (*TLS inspection / SSL break-and-inspect*): el proxy presenta al navegador un certificado emitido por una CA interna instalada en todos los equipos corporativos. Ventajas: ver malware y fugas de datos. Inconvenientes: privacidad (se excluyen banca y salud), rompe aplicaciones con *certificate pinning* y el propio proxy se convierte en un objetivo muy valioso.

---

## 4.8 Cifrado en reposo, en tránsito y en uso

| Estado | Ejemplos de protección |
|---|---|
| **En tránsito** (viajando por la red) | TLS, SSH, IPsec, WireGuard, SMB3 con cifrado, Kerberos/LDAP con firma y sellado |
| **En reposo** (almacenado) | Cifrado de disco completo (BitLocker, FileVault, LUKS), cifrado de bases de datos (TDE), cifrado de objetos en la nube (S3 SSE-KMS, Azure Storage), cifrado de backups |
| **En uso** (procesándose en memoria) | Computación confidencial (Intel TDX/SGX, AMD SEV-SNP, *confidential VMs* en Azure/GCP/AWS Nitro Enclaves) |

> 💡 **Analogía.** En tránsito = el furgón blindado que lleva el dinero. En reposo = la caja fuerte del banco. En uso = contar el dinero dentro de una sala acorazada con cámaras. Si proteges solo el furgón, el dinero sigue expuesto en el banco.

```bash
$ sudo cryptsetup status cryptroot        # Linux: ¿disco cifrado con LUKS?
$ lsblk -f
```
```powershell
PS C:\> manage-bde -status
PS C:\> Get-BitLockerVolume | Select MountPoint,VolumeStatus,EncryptionMethod,ProtectionStatus
```

---

## 4.9 Gestión de claves: donde fallan las empresas

La criptografía moderna casi nunca se rompe matemáticamente; lo que falla es la **gestión de las claves**.

> 📌 **Clave.** La seguridad del cifrado es la seguridad de la clave. AES-256 con la clave escrita en un fichero `config.ini` del repositorio público es igual de seguro que no cifrar.

Buenas prácticas:

- **Generación** con fuentes aleatorias seguras (`/dev/urandom`, `openssl rand`, APIs criptográficas del sistema).
- **Almacenamiento** en **HSM** (*Hardware Security Module*, dispositivo físico a prueba de manipulaciones), **KMS** en la nube (AWS KMS, Azure Key Vault, Google Cloud KMS) o **gestores de secretos** (HashiCorp Vault, AWS Secrets Manager).
- **Rotación** periódica y tras cualquier sospecha.
- **Separación de funciones:** quien administra los datos no debería poder usar las claves sin control.
- **Copia de seguridad de las claves** (¡perder la clave de BitLocker o del backup cifrado = perder los datos!). En AD/Entra ID, las claves de recuperación de BitLocker se pueden custodiar automáticamente.
- **Inventario de certificados** con fechas de caducidad: los certificados caducados causan caídas de servicio sonadas todos los años.

```bash
$ openssl rand -base64 32          # 32 bytes aleatorios, válidos como clave
$ ssh-keygen -t ed25519 -C "analista@empresa"   # par de claves SSH moderno
```

---

## 4.10 Criptografía poscuántica

Un ordenador cuántico suficientemente grande podría romper **RSA y las curvas elípticas** (algoritmo de Shor). Los algoritmos simétricos y hash solo se debilitan a la mitad (algoritmo de Grover), por lo que AES-256 y SHA-384+ siguen siendo seguros.

El riesgo ya es actual por la estrategia **«captura ahora, descifra después»** (*harvest now, decrypt later*): un actor puede grabar hoy tráfico cifrado y guardarlo hasta tener el ordenador cuántico.

En agosto de 2024 el NIST publicó los primeros estándares poscuánticos:

| Estándar | Algoritmo | Uso |
|---|---|---|
| **FIPS 203** | **ML-KEM** (antes Kyber) | Intercambio de claves |
| **FIPS 204** | **ML-DSA** (antes Dilithium) | Firmas digitales |
| **FIPS 205** | **SLH-DSA** (antes SPHINCS+) | Firmas digitales (basadas en hash) |

Los navegadores principales y Cloudflare ya usan intercambio de claves **híbrido** (X25519 + ML-KEM) en TLS 1.3, y OpenSSH lo usa por defecto desde la versión 10. Como defensor, tu tarea es **inventariar dónde se usa criptografía** (*crypto-agility*) para poder migrar cuando toque; la guía de la NSA (CNSA 2.0) y la Comisión Europea plantean calendarios de transición hasta ~2030–2035.

---

## 4.11 Resumen visual: qué usar y qué no

| Necesidad | ✅ Usa | ❌ Evita |
|---|---|---|
| Hash de integridad | SHA-256, SHA-3, BLAKE2/3 | MD5, SHA-1 |
| Guardar contraseñas | Argon2id, bcrypt, scrypt, PBKDF2 (muchas iteraciones) | MD5, SHA-x sin sal y sin estiramiento, cifrado reversible |
| Cifrado simétrico | AES-GCM, ChaCha20-Poly1305 | DES, 3DES, RC4, AES-ECB |
| Asimétrico | RSA ≥ 3072, ECDSA P-256/384, Ed25519, X25519 (+ ML-KEM) | RSA < 2048, DSA |
| Protocolos | TLS 1.3 (o 1.2 bien configurado), SSH con Ed25519, WireGuard, IPsec IKEv2 | SSL, TLS 1.0/1.1, Telnet, FTP, SNMPv1/2c |
| Aleatoriedad | `/dev/urandom`, `secrets` (Python), `crypto.getRandomValues` | `rand()`, `Math.random()` para seguridad |
| Tu propio algoritmo | **Nunca**. «No inventes tu propia criptografía» | |

## 4.12 Práctica integrada

> 🧪 **Práctica 4.2 — Hash y avalancha.** Crea dos ficheros que difieran en una letra y compara sus SHA-256. Después, comprueba la integridad de una ISO descargada con su fichero `SHA256SUMS`.

> 🧪 **Práctica 4.3 — Claves SSH.** Genera un par Ed25519 con `ssh-keygen`, copia la pública a tu servidor del laboratorio con `ssh-copy-id`, y desactiva el login por contraseña (cap. 8). Mira la diferencia entre `~/.ssh/id_ed25519` (privada, permisos 600) e `id_ed25519.pub`.

> 🧪 **Práctica 4.4 — Firma GPG.**
> ```bash
> $ gpg --quick-gen-key "Analista Lab <analista@lab.local>" ed25519 sign 1y
> $ echo "Informe de incidente INC-001" > informe.txt
> $ gpg --detach-sign --armor informe.txt
> $ gpg --verify informe.txt.asc informe.txt
> $ echo "modificado" >> informe.txt && gpg --verify informe.txt.asc informe.txt   # BAD signature
> ```

> 🧪 **Práctica 4.5 — Certificate Transparency.** Busca en <https://crt.sh> los certificados emitidos para un dominio de tu empresa (o uno público). ¿Hay subdominios que no conocías? Eso es **superficie de ataque** que deberías inventariar.

## Resumen

- **Hash** = huella (integridad); para contraseñas, funciones lentas con sal (**Argon2id**, **bcrypt**).
- **Simétrico** (AES-GCM, ChaCha20) = rápido, una clave; **asimétrico** (RSA, ECC) = par de claves; en la práctica, **híbrido**.
- **Firma digital** = hash cifrado con la clave privada → autenticidad, integridad y no repudio.
- **Certificados X.509** + **PKI** responden a «¿de quién es esta clave pública?»; la confianza nace en las **CA raíz**.
- **TLS 1.3** protege el tránsito; aun cifrado, el defensor ve SNI, certificados, JA3/JA4 y patrones temporales.
- La criptografía rara vez falla por matemáticas: falla por **gestión de claves** y **configuraciones obsoletas**.
- Prepárate para la **criptografía poscuántica** (ML-KEM, ML-DSA): inventaria y busca agilidad criptográfica.

## Autoevaluación

1. ¿Por qué MD5 sigue apareciendo en informes de malware si está «roto»?
2. ¿Qué dos problemas resuelve añadir sal y usar bcrypt en lugar de SHA-256 para contraseñas?
3. Si quieres enviar un fichero confidencial a Ana, ¿con qué clave lo cifras: tu privada, tu pública, la privada de Ana o la pública de Ana?
4. Para firmar un documento, ¿qué clave usas?
5. ¿Qué es el *Perfect Forward Secrecy* y por qué importa?
6. Nombra cuatro comprobaciones que hace un navegador al validar un certificado.
7. Un script de Python usa `requests.get(url, verify=False)`. ¿Qué riesgo introduce?
8. ¿Qué significa «captura ahora, descifra después»?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque como **identificador** de un fichero sigue siendo práctico (las bases de datos de malware lo usan). Lo que está roto es su resistencia a colisiones, crítica en usos de seguridad como firmas.
2. La sal evita las tablas arcoíris y que contraseñas iguales tengan el mismo hash; bcrypt es lento a propósito, lo que hace inviable probar miles de millones de contraseñas por segundo.
3. Con la **clave pública de Ana**: solo su clave privada podrá descifrarlo.
4. Tu **clave privada** (y los demás verifican con tu pública).
5. Que cada sesión usa claves efímeras: comprometer la clave privada del servidor en el futuro no permite descifrar sesiones grabadas en el pasado.
6. Cadena de firmas hasta una raíz de confianza, nombre (SAN) coincidente, fechas de validez, estado de revocación (y usos permitidos de la clave).
7. Desactiva la validación del certificado: cualquiera en medio puede suplantar al servidor (MitM) sin que el script se entere.
8. Que un adversario graba hoy comunicaciones cifradas para descifrarlas cuando disponga de un ordenador cuántico capaz de romper RSA/ECC.
</details>

## Referencias

- Christof Paar y Jan Pelzl, *Understanding Cryptography* (y sus vídeos gratuitos).
- Dan Boneh, *Cryptography I* (Coursera, gratuito).
- Mozilla, *Server Side TLS*: <https://wiki.mozilla.org/Security/Server_Side_TLS>
- OWASP, *Password Storage Cheat Sheet*.
- NIST FIPS 203/204/205 (2024); NIST SP 800-57 (gestión de claves); NIST SP 800-52r2 (TLS).
- CCN-STIC 807 (criptología de empleo en el ENS).
