# Capítulo 33. Identidad, Zero Trust y gestión de accesos privilegiados (PAM)

**Nivel:** 🟡 Intermedio → 🔴 Experto · **Tiempo estimado:** 12 horas · **Certificaciones relacionadas:** **SC-300**, CISSP (dominio 5), CyberArk Defender/Sentry, Okta Certified Professional/Administrator, Certified Identity and Access Manager (CIAM), CISA *Zero Trust* (formación)

## Lo que aprenderás

- **IAM** completo: ciclo de vida de identidades (**JML**: *Joiner–Mover–Leaver*), **IGA**, revisiones de acceso, roles (**RBAC/ABAC**).
- **Federación y SSO**: **SAML 2.0**, **OAuth 2.0**, **OpenID Connect**, **SCIM**; tokens JWT y sus riesgos.
- **Autenticación moderna**: MFA resistente a phishing, **passkeys/FIDO2**, *passwordless*.
- **Zero Trust**: principios (NIST SP 800-207), pilares (modelo de madurez de CISA) y cómo implantarlo por fases.
- **PAM**: bóvedas, rotación, **JIT/JEA**, grabación de sesiones, cuentas de servicio y **identidades no humanas**.
- **ITDR**: detectar y responder a ataques de identidad.

> 💡 **Analogía.** El modelo tradicional es un **castillo con foso**: una vez dentro de las murallas, te mueves libremente. **Zero Trust** es un **hospital moderno**: tu tarjeta abre solo las puertas que necesitas para tu turno, cada puerta comprueba tu tarjeta (y si llevas el uniforme correcto), las zonas críticas (quirófanos, farmacia) piden además un código y queda registrado quién entró y cuándo. Que estés «dentro del edificio» no te da acceso a nada por sí solo.

---

## 33.1 Gestión de identidades y accesos (IAM)

### Ciclo de vida: Joiner–Mover–Leaver

| Fase | Riesgos | Controles |
|---|---|---|
| **Joiner** (alta) | Permisos copiados de «otro igual», cuentas creadas a mano | **Aprovisionamiento automático** desde RR. HH. (fuente autorizada) con roles predefinidos; MFA desde el primer día (*Temporary Access Pass*) |
| **Mover** (cambio de puesto) | **Acumulación de permisos** (*privilege creep*): conserva los antiguos | Recalcular permisos por rol, retirar los anteriores, revisión |
| **Leaver** (baja) | **Cuentas huérfanas** activas de ex-empleados, accesos SaaS no centralizados | **Desactivación automática e inmediata** al registrar la baja en RR. HH., revocación de sesiones, recuperación de dispositivos, transferencia de datos |

### IGA (*Identity Governance and Administration*)

Herramientas (SailPoint, Saviynt, Omada, One Identity, **Microsoft Entra ID Governance**, Okta Identity Governance) que automatizan el ciclo de vida, gestionan **solicitudes y aprobaciones** de acceso, aplican **segregación de funciones** (SoD: quien crea proveedores no puede aprobar pagos) y ejecutan **campañas de revisión de accesos** (*access reviews*/*recertification*).

### Modelos de autorización

| Modelo | Idea | Ejemplo |
|---|---|---|
| **RBAC** (por roles) | Permisos asignados a roles; usuarios en roles | «Contabilidad» puede leer el ERP de facturas |
| **ABAC** (por atributos) | Reglas sobre atributos del usuario, recurso, entorno | «Médicos del servicio de cardiología pueden ver historias de pacientes ingresados en cardiología, desde dispositivos gestionados» |
| **ReBAC** (por relaciones) | Permisos según relaciones (propietario de, miembro de) | Google Zanzibar, OpenFGA |
| **PBAC** (por políticas) | Políticas centralizadas evaluadas en tiempo real | OPA, Cedar (AWS Verified Permissions) |

---

## 33.2 Federación y SSO

**SSO** (*Single Sign-On*): el usuario se autentica **una vez** en un **proveedor de identidad (IdP)** (Entra ID, Okta, Ping, Google, Keycloak, AD FS) y accede a muchas aplicaciones (**proveedores de servicio**, SP / *relying parties*) sin volver a introducir credenciales.

![Flujo de OpenID Connect (código de autorización con PKCE)](img/oidc-flujo.svg)

| Protocolo | Para qué | Formato | Notas de seguridad |
|---|---|---|---|
| **SAML 2.0** | SSO empresarial (web) | Aserciones **XML firmadas** | Validar firma y destinatario; ataques de *XML Signature Wrapping*; **Golden SAML** (robo del certificado de firma del IdP) |
| **OAuth 2.0** | **Autorización delegada**: una app accede a una API en tu nombre | *Access tokens* (a menudo JWT), *refresh tokens* | No es autenticación por sí solo; usar **PKCE**, evitar el flujo implícito, *scopes* mínimos, validar `redirect_uri` exactamente; **consentimiento ilícito** (cap. 20) |
| **OpenID Connect (OIDC)** | **Autenticación** sobre OAuth 2.0 | **ID token** (JWT) | Validar `iss`, `aud`, `exp`, `nonce`, firma |
| **SCIM 2.0** | **Aprovisionamiento** automático de usuarios en aplicaciones SaaS | REST/JSON | Crucial para el *Leaver*: la baja en el IdP propaga la desactivación |
| **Kerberos / NTLM** | Autenticación en redes Windows | | Caps. 11–12 |

### JWT: anatomía y errores comunes

Un **JWT** tiene tres partes en Base64URL separadas por puntos: **cabecera** (algoritmo), **carga** (*claims*: `sub`, `iss`, `aud`, `exp`, `scp`/`roles`…) y **firma**.

```text
eyJhbGciOiJSUzI1NiIsImtpZCI6IjEyMyJ9 . eyJzdWIiOiJhZ2FyY2lhIiwiYXVkIjoiYXBpLWZhY3R1cmFzIiwiZXhwIjoxNzk2NjQ0ODAwfQ . (firma)
{"alg":"RS256","kid":"123"}             {"sub":"agarcia","aud":"api-facturas","exp":1796644800}
```

| Error | Consecuencia | Corrección |
|---|---|---|
| Aceptar `alg: none` o confundir algoritmos (RS256 ↔ HS256) | Tokens falsificados | Fijar los algoritmos permitidos en el servidor |
| No validar `aud` / `iss` | Tokens de otra aplicación aceptados | Validar siempre |
| No comprobar `exp` | Tokens eternos | Validar caducidad, tokens de vida corta |
| Datos sensibles en la carga | El JWT **no está cifrado**, solo firmado: cualquiera lo lee | No incluir secretos |
| Tokens en `localStorage` | Robo por XSS | Cookies `HttpOnly`/`Secure`/`SameSite`, o patrones BFF |

> 🔍 **Robo de tokens** (*token theft*, *pass-the-cookie*): los *infostealers* roban cookies de sesión y *refresh tokens* de los navegadores; con ellos, el atacante **se salta el MFA**. Defensas: dispositivos gestionados con EDR, **vinculación del token al dispositivo** (Token Protection en Entra, **DBSC** — *Device Bound Session Credentials* — en Chrome), duración corta de sesiones, **evaluación continua de acceso** (CAE) y detección de reutilización desde otra IP/dispositivo.

---

## 33.3 Autenticación moderna

| Factor | Ejemplos |
|---|---|
| **Algo que sabes** | Contraseña, PIN |
| **Algo que tienes** | Móvil con app, llave de seguridad, tarjeta inteligente |
| **Algo que eres** | Huella, rostro (normalmente desbloquea un factor «que tienes», no viaja a la red) |

### Contraseñas: lo que dice el NIST hoy

**NIST SP 800-63B-4** (revisión final publicada en 2025) mantiene y refuerza las recomendaciones modernas:

- Longitud mínima de **15** caracteres si la contraseña es el único factor (8 como mínimo absoluto cuando forma parte de MFA); permitir al menos 64.
- **Sin reglas de composición** arbitrarias (mayúsculas + números + símbolos) y **sin caducidad periódica** forzada: solo cambiar ante indicios de compromiso.
- Comprobar contra **listas de contraseñas comprometidas** y comunes.
- Permitir **pegar** (gestores de contraseñas) y todos los caracteres, incluidos espacios.

### Passkeys y FIDO2

**FIDO2** = **WebAuthn** (API del navegador) + **CTAP** (protocolo con el autenticador). Al registrarse, el dispositivo crea un **par de claves** único para ese sitio; la clave privada nunca sale del dispositivo (o del gestor sincronizado). Al iniciar sesión, firma un **reto** del servidor, ligado al **origen** (dominio).

| Tipo | Ejemplos | Notas |
|---|---|---|
| **Llaves de seguridad** (*device-bound*) | YubiKey, Feitian, Google Titan, Token2 | Máxima garantía; ideales para administradores y *break-glass* |
| **Passkeys sincronizadas** | iCloud Keychain, Google Password Manager, 1Password, Bitwarden, Microsoft Authenticator | Comodidad para usuarios; seguridad depende de la cuenta que las sincroniza |
| **Plataforma** | Windows Hello for Business, Touch ID | Ligadas al dispositivo |

> 📌 **Por qué resisten el phishing:** la credencial está ligada criptográficamente al **dominio real**. En `login-microsoftonline.verify-sso.top` el navegador **no ofrecerá** la passkey de `login.microsoftonline.com`. No hay código que el usuario pueda «dictar» al atacante.

---

## 33.4 Zero Trust

### Principios (NIST SP 800-207)

1. Todos los datos y servicios son **recursos**.
2. Toda comunicación se **protege** independientemente de la ubicación de red (estar en la LAN no da confianza).
3. El acceso se concede **por sesión** y con **mínimo privilegio**.
4. El acceso se decide por **política dinámica** (identidad, dispositivo, comportamiento, entorno).
5. Se **monitoriza** la integridad y postura de todos los activos.
6. Autenticación y autorización **dinámicas y estrictas** antes de cada acceso.
7. Se **recoge información** para mejorar continuamente.

```mermaid
flowchart LR
    S[👩 Sujeto<br/>usuario + dispositivo] -->|solicita| PEP[🚪 PEP<br/>punto de aplicación<br/>proxy, gateway, agente]
    PEP <-->|¿permito?| PDP[🧠 PDP<br/>motor de políticas<br/>+ administrador]
    PDP <--- SIG["📡 Señales:<br/>IdP y MFA · postura del<br/>dispositivo (MDM/EDR) · CTI ·<br/>SIEM/UEBA · clasificación de datos"]
    PEP -->|sesión concedida,<br/>mínima y vigilada| R[🗄️ Recurso]
```

### Modelo de madurez de Zero Trust de CISA (v2.0)

| Pilar | Tradicional → Inicial → Avanzado → **Óptimo** |
|---|---|
| **Identidad** | Contraseñas y MFA básico → MFA resistente a phishing, evaluación continua del riesgo |
| **Dispositivos** | Inventario manual → postura en tiempo real que condiciona el acceso |
| **Redes** | Perímetro amplio → microsegmentación, cifrado de todo el tráfico |
| **Aplicaciones y cargas** | Acceso por red → acceso por aplicación (ZTNA), autorización continua |
| **Datos** | Sin clasificar → clasificación, cifrado, DLP y acceso por atributos |
| Transversales | **Visibilidad y analítica**, **automatización y orquestación**, **gobierno** |

### Implantar Zero Trust por fases (realista)

| Fase | Acciones |
|---|---|
| 1 | **Inventario** de identidades, dispositivos, aplicaciones y datos críticos; IdP único con **SSO** para todo |
| 2 | **MFA para todos**, resistente a phishing para privilegiados; bloquear autenticación heredada |
| 3 | **Dispositivos gestionados** y conformes como condición para acceder a datos (acceso condicional) |
| 4 | Sustituir VPN de acceso amplio por **ZTNA** por aplicación; **microsegmentación** de lo crítico (cap. 13) |
| 5 | **PAM/JIT** para privilegios; clasificación y protección de datos |
| 6 | Señales de riesgo en tiempo real (UEBA, EDR) que **modifican** el acceso; automatización de respuestas |

> ⚠️ **Zero Trust no es un producto** que se compra, aunque muchos fabricantes lo vendan así: es una **estrategia** y una arquitectura que se implanta por pasos durante años.

---

## 33.5 PAM: gestión de accesos privilegiados

Las cuentas privilegiadas son el **objetivo final** de casi todos los ataques (cap. 12).

| Capacidad | Descripción |
|---|---|
| **Descubrimiento** | Encontrar todas las cuentas privilegiadas: administradores de dominio, locales, de bases de datos, de red, de nube, de servicio, claves SSH, secretos en scripts |
| **Bóveda** (*vault*) | Guardar credenciales cifradas; el usuario **no conoce** la contraseña; se inyecta en la sesión |
| **Rotación** | Cambiar contraseñas automáticamente tras cada uso o periódicamente (**LAPS** para administradores locales, cap. 10) |
| **Acceso JIT** (*Just-In-Time*) | Privilegios concedidos **temporalmente** tras solicitud y aprobación (PIM en Entra, grupos temporales en AD con TTL) |
| **JEA** (*Just Enough Administration*) | Solo los comandos necesarios (endpoints de PowerShell restringidos, `sudo` con comandos concretos) |
| **Gestión de sesiones** | Proxy de sesión que **graba** (vídeo y teclado), permite supervisión en vivo y corte |
| **Elevación en el endpoint** (EPM) | Usuarios sin administrador local; elevación de aplicaciones concretas según política |
| **Secretos de aplicaciones** | Gestores de secretos para código, CI/CD y servicios (HashiCorp Vault, AWS Secrets Manager, Azure Key Vault, CyberArk Conjur) |

Productos: **CyberArk**, **BeyondTrust**, **Delinea**, **Wallix** (europeo), **Senhasegura**, **Keeper**, **StrongDM**, **Teleport**; abiertos: **HashiCorp Vault/OpenBao**, **Apache Guacamole** + bóveda, **Teleport Community**.

### Identidades no humanas (NHI)

Cuentas de servicio, *service principals*, roles de cargas de trabajo, claves de API, tokens de bots y **agentes de IA**: en muchas organizaciones **superan en número a las humanas** por decenas a uno, y suelen tener **permisos excesivos, secretos que no caducan y nadie que las revise**.

| Riesgo | Control |
|---|---|
| Secretos de larga duración filtrados (repositorios, logs) | Identidades gestionadas / federación de cargas (OIDC), rotación, escaneo de secretos |
| Permisos excesivos | Mínimo privilegio, revisión periódica, CIEM |
| Sin propietario | Inventario con **propietario responsable** y fecha de revisión |
| Cuentas de servicio de AD con SPN y contraseñas débiles | **gMSA**, contraseñas largas, AES (cap. 12) |
| Agentes de IA con acceso amplio | Identidad propia, permisos delegados y acotados (cap. 23) |

---

## 33.6 ITDR: detección y respuesta de amenazas de identidad

**ITDR** (*Identity Threat Detection and Response*) agrupa la detección específica de ataques a la identidad, tanto on-premises como en la nube: **Microsoft Defender for Identity**, CrowdStrike Falcon Identity, SentinelOne Singularity Identity, Semperis, Silverfort, Netwrix, Proofpoint Identity Threat Defense…

| Ataque | Señal |
|---|---|
| Fuerza bruta / spraying | Fallos repartidos (caps. 20, 25) |
| Kerberoasting, AS-REP roasting | 4769 RC4, 4768 sin preautenticación |
| DCSync, DCShadow | Replicación desde no-DC |
| Golden/Silver ticket | Anomalías en tickets, cuentas inexistentes |
| Pass-the-hash / ticket | Logon tipo 9, NTLM desde equipos inusuales |
| Robo de tokens / AiTM | Mismo token desde dos dispositivos/IPs, *anomalous token* |
| Persistencia | Nuevos métodos MFA, apps con credenciales, cambios de federación |
| Escalada | Cambios en grupos privilegiados, ACL de AdminSDHolder, GPO |

## 33.7 Práctica integrada

> 🧪 **Práctica 33.1 — SSO con Keycloak.** Despliega **Keycloak** (Docker), crea un *realm* «empresa», federa los usuarios de DC01 por LDAP y protege una aplicación de ejemplo con **OIDC** (código + PKCE). Captura un ID token y decodifícalo en **jwt.io** o con `jq` (solo de tu laboratorio). Añade **WebAuthn** (passkeys) como segundo factor.

> 🧪 **Práctica 33.2 — JIT en AD.** En DC01, con el nivel funcional 2016+ y la **característica PAM de AD** activada (`Enable-ADOptionalFeature 'Privileged Access Management Feature'`), añade un usuario a *Domain Admins* con un **TTL de 30 minutos** (`Add-ADGroupMember -MemberTimeToLive`) y comprueba que sale automáticamente. Genera la alerta correspondiente en Wazuh (4728/4729).

> 🧪 **Práctica 33.3 — Inventario de NHI.** Haz un inventario de las identidades no humanas de tu laboratorio (cuentas de servicio de AD, cuentas de Wazuh, claves de API, *service principals* de tu tenant de pruebas): propietario, permisos, tipo de secreto, caducidad. Propón tres mejoras.

## Resumen

- IAM: ciclo **Joiner–Mover–Leaver** automatizado desde RR. HH.; **IGA** y revisiones de acceso; RBAC/ABAC.
- Federación: **SAML** (SSO empresarial), **OAuth 2.0** (autorización), **OIDC** (autenticación), **SCIM** (aprovisionamiento); validar JWT bien; proteger los tokens.
- Contraseñas según **NIST 800-63B-4**; **passkeys/FIDO2** resistentes a phishing.
- **Zero Trust**: nunca confiar por ubicación, verificar siempre, mínimo privilegio, señales dinámicas; implantación por fases (CISA ZTMM).
- **PAM**: descubrimiento, bóveda, rotación, **JIT/JEA**, grabación, EPM; **identidades no humanas** con propietario y sin secretos largos.
- **ITDR**: detección específica de ataques a la identidad.

## Autoevaluación

1. ¿Qué es el *privilege creep* y cómo se evita?
2. ¿Por qué OAuth 2.0 no es un protocolo de autenticación?
3. Nombra tres validaciones obligatorias de un ID token de OIDC.
4. ¿Qué dice NIST 800-63B sobre la caducidad periódica de contraseñas?
5. ¿Por qué las passkeys resisten el phishing?
6. ¿Qué son el PDP y el PEP en Zero Trust?
7. ¿Por qué las identidades no humanas son un riesgo creciente?

<details>
<summary><strong>Soluciones</strong></summary>

1. La acumulación de permisos al cambiar de puesto sin retirar los anteriores; se evita recalculando permisos por rol en cada cambio y con revisiones de acceso periódicas.
2. Porque está diseñado para **delegar autorización** de acceso a recursos; no define cómo verificar la identidad del usuario ante el cliente (para eso está OIDC).
3. Firma, emisor (`iss`), audiencia (`aud`), caducidad (`exp`) y `nonce`.
4. Que no debe forzarse; solo debe cambiarse ante indicios de compromiso.
5. Porque la credencial está ligada criptográficamente al dominio legítimo y el navegador no la usará en un dominio distinto; no hay secreto que el usuario pueda revelar.
6. El PDP (*Policy Decision Point*) decide si se concede el acceso según las políticas y señales; el PEP (*Policy Enforcement Point*) aplica esa decisión permitiendo o bloqueando la conexión.
7. Porque son muy numerosas, suelen tener permisos excesivos y secretos de larga duración, no tienen MFA ni propietario claro y rara vez se revisan.
</details>

## Referencias

- NIST SP 800-207 (*Zero Trust Architecture*), SP 800-63-4 (*Digital Identity Guidelines*).
- CISA, *Zero Trust Maturity Model v2.0*; NSA, guías de Zero Trust por pilares.
- OASIS SAML 2.0; RFC 6749 (OAuth 2.0), RFC 7636 (PKCE), RFC 9700 (*OAuth 2.0 Security BCP*), OpenID Connect Core; RFC 7643/7644 (SCIM).
- FIDO Alliance: <https://fidoalliance.org/passkeys/>
- Microsoft, *Enterprise access model* y *Privileged access strategy*.
- OWASP, *Non-Human Identities Top 10* (2025).
