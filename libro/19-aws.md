# Capítulo 19. Seguridad en AWS

**Nivel:** 🟡 Intermedio → 🟠 Avanzado · **Tiempo estimado:** 16 horas · **Certificaciones relacionadas:** AWS Certified Cloud Practitioner, **AWS Certified Security – Specialty (SCS-C02)**, AWS Solutions Architect Associate, CCSK, GCLD/GPCS (SANS)

## Lo que aprenderás

- La estructura de una organización AWS segura: **Organizations, OU, SCP, Control Tower, landing zone**.
- **IAM** a fondo: usuarios, grupos, roles, políticas, evaluación de permisos, **IAM Identity Center**.
- Protección de la cuenta raíz y de las credenciales.
- Red: **VPC**, Security Groups, NACL, endpoints, **IMDSv2**.
- Datos: **S3** (Block Public Access, políticas de bucket), **KMS**, Secrets Manager.
- Registro y detección: **CloudTrail**, **GuardDuty**, **Security Hub**, **Config**, **Detective**, **Security Lake**.
- Cómo **investigar** un incidente en AWS con CloudTrail y Athena, y cómo **responder** (aislar instancias, revocar credenciales).

---

## 19.1 Organización multicuenta

En AWS, la **cuenta** es la frontera de aislamiento más fuerte. La buena práctica es **muchas cuentas** organizadas en **AWS Organizations**:

```mermaid
flowchart TB
    M["🏛️ Cuenta de gestión (management)<br/>solo facturación y Organizations<br/>¡nada de cargas!"]
    M --> SEC["OU Security"]
    M --> INF["OU Infrastructure"]
    M --> WL["OU Workloads"]
    M --> SBX["OU Sandbox"]
    SEC --> LOG["📜 Cuenta Log Archive<br/>CloudTrail/Config de toda la org,<br/>buckets inmutables"]
    SEC --> AUD["🔍 Cuenta Security Tooling / Audit<br/>administrador delegado de<br/>GuardDuty, Security Hub, Detective"]
    INF --> NET["🌐 Cuenta de red<br/>Transit Gateway, inspección"]
    WL --> PROD["🟥 Prod"]
    WL --> DEV["🟩 Dev / Test"]
    SBX --> S1["🧪 Pruebas personales<br/>presupuesto limitado"]
```

- **AWS Control Tower** despliega esta estructura (*landing zone*) con controles preventivos y detectivos.
- **SCP** (*Service Control Policies*): límites máximos de permisos para cuentas/OU (no conceden, **restringen**; afectan incluso al root de las cuentas miembro). **RCP** (*Resource Control Policies*, 2024) limitan lo que se puede hacer **sobre los recursos** desde fuera.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtegerRegistro",
      "Effect": "Deny",
      "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail",
                 "guardduty:DeleteDetector", "guardduty:DisassociateFromMasterAccount",
                 "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder"],
      "Resource": "*"
    },
    {
      "Sid": "SoloRegionesUE",
      "Effect": "Deny",
      "NotAction": ["iam:*", "organizations:*", "sts:*", "support:*", "cloudfront:*", "route53:*", "budgets:*"],
      "Resource": "*",
      "Condition": { "StringNotEquals": { "aws:RequestedRegion": ["eu-west-1", "eu-south-2", "eu-central-1"] } }
    },
    {
      "Sid": "NoSalirDeLaOrganizacion",
      "Effect": "Deny",
      "Action": "organizations:LeaveOrganization",
      "Resource": "*"
    }
  ]
}
```

> 📌 **Clave.** Esta SCP impide que un atacante (o un administrador despistado) **apague el registro**, use **regiones no autorizadas** (los mineros de criptomonedas suelen lanzar instancias en regiones que nadie vigila) o saque la cuenta de la organización.

---

## 19.2 IAM: identidades y permisos

| Elemento | Qué es | Recomendación |
|---|---|---|
| **Usuario raíz** (*root*) | Dueño absoluto de la cuenta (el correo del registro) | MFA físico, **sin claves de acceso**, no usar nunca salvo tareas que lo requieran; en organizaciones, **gestión centralizada del root** (2024) para eliminar sus credenciales en las cuentas miembro |
| **Usuario IAM** | Identidad con credenciales de larga duración (contraseña y/o *access keys*) | **Evitar**: usar **IAM Identity Center** (SSO) para personas |
| **Grupo IAM** | Conjunto de usuarios | — |
| **Rol IAM** | Identidad **asumible**, con **credenciales temporales** (STS) | **Lo preferido** para personas (vía SSO), servicios, instancias, CI/CD (OIDC) |
| **Política** | Documento JSON que permite/deniega acciones sobre recursos | Mínimo privilegio, condiciones |
| **IAM Identity Center** | SSO para personas, federado con tu IdP (Entra ID, Okta…) y *permission sets* por cuenta | **Estándar** para acceso humano |

### Anatomía de una política

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "LecturaBucketInformes",
    "Effect": "Allow",
    "Action": ["s3:GetObject", "s3:ListBucket"],
    "Resource": ["arn:aws:s3:::empresa-informes", "arn:aws:s3:::empresa-informes/*"],
    "Condition": {
      "Bool": { "aws:MultiFactorAuthPresent": "true" },
      "IpAddress": { "aws:SourceIp": "198.51.100.0/24" }
    }
  }]
}
```

| Campo | Significado |
|---|---|
| `Effect` | `Allow` o `Deny` |
| `Action` | Operaciones de la API (`servicio:Acción`) |
| `Resource` | **ARN** de los recursos |
| `Condition` | Condiciones (MFA, IP, etiquetas, VPC, organización…) |
| `Principal` | (En políticas de recurso) quién puede |

### Cómo decide AWS

```mermaid
flowchart TD
    A[Petición] --> B{¿Algún Deny explícito<br/>en cualquier política?}
    B -->|sí| D[❌ DENEGADO]
    B -->|no| C{¿SCP/RCP lo permite?}
    C -->|no| D
    C -->|sí| E{¿Política de recurso<br/>o de identidad lo permite?}
    E -->|no| D
    E -->|sí| F{¿Permissions boundary<br/>y política de sesión lo permiten?}
    F -->|no| D
    F -->|sí| G[✅ PERMITIDO]
```

> 💡 **Analogía.** **Por defecto todo está prohibido.** Un permiso es una llave; un `Deny` explícito es un candado que **ninguna llave abre**. Las SCP son el reglamento del edificio: aunque tu jefe te dé una llave, si el reglamento lo prohíbe, no entras.

### Escalada de privilegios en IAM

Permisos que parecen inocentes pero permiten **hacerse administrador**:

| Permiso peligroso | Por qué |
|---|---|
| `iam:CreatePolicyVersion` / `iam:SetDefaultPolicyVersion` | Reescribir tu política para darte `*:*` |
| `iam:AttachUserPolicy` / `iam:PutUserPolicy` / `iam:AttachRolePolicy` | Adjuntarte `AdministratorAccess` |
| `iam:CreateAccessKey` sobre otros usuarios | Crear claves de un administrador |
| `iam:UpdateAssumeRolePolicy` | Permitirte asumir un rol privilegiado |
| `iam:PassRole` + `ec2:RunInstances` / `lambda:CreateFunction` | Lanzar un recurso con un rol potente y usar sus credenciales |
| `iam:UpdateLoginProfile` | Cambiar la contraseña de otro usuario |

Herramientas para encontrarlos: **IAM Access Analyzer** (accesos externos, permisos no usados, validación de políticas), **PMapper**, **Cloudsplaining**, CIEM comerciales.

```bash
$ aws sts get-caller-identity                     # ¿quién soy? (lo primero que hace también un atacante)
$ aws iam generate-credential-report && aws iam get-credential-report --query Content --output text | base64 -d | column -t -s, | head
$ aws iam list-users --query 'Users[].[UserName,CreateDate,PasswordLastUsed]' --output table
$ aws iam list-access-keys --user-name svc-backup
$ aws accessanalyzer list-findings --analyzer-arn <arn> --filter '{"status":{"eq":["ACTIVE"]}}'
```

![Revisión de credenciales IAM con la CLI](capturas/aws-iam-credenciales.svg)

---

## 19.3 Red en AWS

| Componente | Función | Buenas prácticas |
|---|---|---|
| **VPC** | Red virtual aislada | Subredes públicas solo para balanceadores/NAT; cargas en **subredes privadas** |
| **Security Group** | Firewall **con estado** por interfaz (solo reglas *allow*) | Referenciar otros SG en lugar de IPs; **nunca** `0.0.0.0/0` a 22/3389/bases de datos |
| **NACL** | Firewall **sin estado** por subred (allow y deny) | Bloqueos gruesos |
| **VPC endpoints / PrivateLink** | Acceso a servicios AWS (S3, KMS…) sin salir a Internet | Con **políticas de endpoint**; condiciones `aws:SourceVpce` en buckets |
| **AWS Network Firewall** | IDS/IPS y filtrado por dominio (compatible con reglas Suricata) | Control de salida (*egress*) |
| **Route 53 Resolver DNS Firewall** | Bloqueo de dominios maliciosos | Listas gestionadas de AWS |
| **AWS WAF**, **Shield** | WAF y anti-DDoS | Shield Advanced para lo crítico |
| **Systems Manager Session Manager** | Acceso a instancias **sin abrir SSH/RDP**, con IAM y registro | **Sustituye al bastión** |

### IMDSv2: cerrar la puerta del caso Capital One

El servicio de metadatos (`http://169.254.169.254`) entrega las credenciales del rol de la instancia. **IMDSv1** respondía a cualquier GET (explotable por SSRF). **IMDSv2** exige obtener antes un **token** con una petición `PUT` y una cabecera, algo que un SSRF típico no puede hacer.

```bash
# Cómo se consulta con IMDSv2 (desde la instancia)
$ TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 300")
$ curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/
# Exigir IMDSv2 en una instancia existente
$ aws ec2 modify-instance-metadata-options --instance-id i-0abc123 --http-tokens required --http-put-response-hop-limit 1
# Por defecto en toda la cuenta/región para instancias nuevas
$ aws ec2 modify-instance-metadata-defaults --http-tokens required
```

---

## 19.4 Datos: S3, KMS y secretos

### S3

| Control | Qué hace |
|---|---|
| **S3 Block Public Access** (nivel cuenta y bucket) | Impide cualquier acceso público. **Activado por defecto** en buckets nuevos desde 2023; actívalo también a nivel de cuenta/organización |
| **Object Ownership = Bucket owner enforced** | Desactiva las ACL (el modelo antiguo y confuso) |
| **Política de bucket** | Restringir a la organización (`aws:PrincipalOrgID`), a un VPC endpoint, exigir TLS (`aws:SecureTransport`) |
| **Cifrado** | SSE-S3 por defecto; **SSE-KMS** con clave gestionada por el cliente para datos sensibles |
| **Versionado + Object Lock** (modo *compliance*) | Protección contra borrado y ransomware (cap. 34) |
| **Registro** | **CloudTrail data events** para S3 (GetObject/PutObject) en buckets sensibles; *server access logs* |
| **Amazon Macie** | Descubre datos sensibles (DNI, tarjetas, IBAN…) en buckets |

```json
"Statement": [
  {
    "Sid": "DenegarFueraDeMiOrganizacion",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": ["arn:aws:s3:::empresa-nominas", "arn:aws:s3:::empresa-nominas/*"],
    "Condition": { "StringNotEquals": { "aws:PrincipalOrgID": "o-ab12cd34ef" } }
  },
  {
    "Sid": "DenegarSinTLS",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": ["arn:aws:s3:::empresa-nominas", "arn:aws:s3:::empresa-nominas/*"],
    "Condition": { "Bool": { "aws:SecureTransport": "false" } }
  }
]
```

> ⚠️ **Ojo con la lógica de condiciones.** ¿Por qué dos sentencias y no una con las dos condiciones juntas? Porque varias claves dentro del mismo bloque `Condition` se combinan con **Y**: un único Deny solo se aplicaría a quien estuviera fuera de la organización **y además** sin TLS, dejando pasar a un externo con TLS. Errores así son muy comunes: valida siempre con **IAM Access Analyzer** (*policy validation*) y con pruebas. (Si el bucket lo usan servicios de AWS en tu nombre, añade las excepciones necesarias, p. ej. con `aws:PrincipalIsAWSService`.)

### KMS y secretos

- **KMS**: claves gestionadas por AWS o por el cliente (*CMK*); **políticas de clave** que separan administradores de la clave y usuarios; rotación automática; cada uso queda en CloudTrail.
- **Secrets Manager**: secretos con **rotación automática** (bases de datos). Nunca secretos en variables de entorno en claro, en el código o en *user data*.

---

## 19.5 Registro y detección

| Servicio | Qué registra / detecta | Configuración recomendada |
|---|---|---|
| **CloudTrail** | **Toda llamada a la API** (quién, qué, cuándo, desde dónde): *management events*; opcionalmente *data events* (S3, Lambda…) | **Trail de organización**, multirregión, a un bucket de la cuenta **Log Archive** con Object Lock, **validación de integridad** de ficheros; CloudTrail Lake o Athena para consultas |
| **AWS Config** | Inventario e historial de configuración de recursos; reglas de cumplimiento | Agregador de organización; *conformance packs* (CIS, NIST) |
| **GuardDuty** | **Detección de amenazas** gestionada: analiza CloudTrail, VPC Flow Logs, DNS, y opcionalmente S3, EKS, RDS, Lambda, **Runtime Monitoring**, **Malware Protection** | Activado en **todas las cuentas y regiones** con administrador delegado; *Extended Threat Detection* correlaciona secuencias de ataque |
| **Security Hub** | Agrega hallazgos (GuardDuty, Inspector, Macie, Config, terceros) y evalúa estándares (**AWS FSBP**, CIS) | Agregación entre regiones; integración con el SIEM |
| **Inspector** | Vulnerabilidades en EC2, imágenes de contenedor (ECR) y Lambda | Activado en toda la organización |
| **Detective** | Grafos para **investigar** hallazgos (comportamiento de identidades, IPs) | Para analistas |
| **VPC Flow Logs** | Flujos de red | En VPC críticas, a S3/CloudWatch |
| **Security Lake** | Lago de datos de seguridad en formato **OCSF** | Para alimentar el SIEM |
| **IAM Access Analyzer** | Accesos externos/no usados | Analizador de organización |

### Leer un evento de CloudTrail

```json
{
  "eventVersion": "1.10",
  "userIdentity": {
    "type": "IAMUser",
    "arn": "arn:aws:iam::111122223333:user/svc-backup",
    "accessKeyId": "AKIAEXAMPLEKEY12345",
    "userName": "svc-backup"
  },
  "eventTime": "2026-12-07T03:14:22Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "CreateUser",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.77",
  "userAgent": "aws-cli/2.17.3 md/awscrt#0.20.11 ua/2.0 os/linux#6.8 md/arch#x86_64 lang/python#3.11",
  "requestParameters": { "userName": "support-sync" },
  "responseElements": { "user": { "userName": "support-sync", "arn": "arn:aws:iam::111122223333:user/support-sync" } },
  "errorCode": null,
  "eventType": "AwsApiCall",
  "recipientAccountId": "111122223333"
}
```

> 🔍 Aquí ya hay cuatro señales: una **cuenta de servicio** de copias (`svc-backup`) que **crea usuarios** (no es su función), a las **03:14**, desde una **IP externa desconocida**, usando la CLI desde Linux. Probablemente sus claves se filtraron.

### Eventos de CloudTrail que deben alertar

| Categoría | `eventName` |
|---|---|
| **Desactivar defensas** | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector` (GuardDuty), `DeleteFlowLogs`, `StopConfigurationRecorder`, `DisableSecurityHub` |
| **Persistencia** | `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `AttachUserPolicy`, `PutUserPolicy`, `CreateRole` + `UpdateAssumeRolePolicy` con cuentas externas |
| **Uso del root** | Cualquier evento con `userIdentity.type = Root` |
| **Exposición de datos** | `PutBucketPolicy`, `PutBucketAcl`, `DeletePublicAccessBlock`, `ModifySnapshotAttribute` (compartir snapshot), `ModifyDBSnapshotAttribute`, `PutBucketReplication` hacia otra cuenta |
| **Reconocimiento** | Ráfagas de `List*`/`Describe*`/`Get*`, muchos `AccessDenied` seguidos |
| **Consola** | `ConsoleLogin` con `"MFAUsed": "No"`, fallidos, desde países nuevos |
| **Recursos** | `RunInstances` de tipos GPU/grandes o en regiones no usadas; `CreateKeyPair`/`ImportKeyPair` |
| **Ransomware cloud** | `PutBucketEncryption`/`CopyObject` con claves KMS **de otra cuenta**, `ScheduleKeyDeletion`, `DeleteObject` masivos, `PutBucketLifecycleConfiguration` que expira objetos |

### Investigar con Athena

```sql
-- Todo lo que hizo una clave de acceso concreta en los últimos 7 días
SELECT eventtime, eventsource, eventname, awsregion, sourceipaddress, useragent, errorcode
FROM cloudtrail_logs
WHERE useridentity.accesskeyid = 'AKIAEXAMPLEKEY12345'
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '7' day
ORDER BY eventtime;

-- Identidades con muchos AccessDenied (enumeración con credenciales robadas)
SELECT useridentity.arn, sourceipaddress, count(*) AS denegados
FROM cloudtrail_logs
WHERE errorcode IN ('AccessDenied', 'Client.UnauthorizedOperation')
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '1' day
GROUP BY 1, 2 HAVING count(*) > 50 ORDER BY denegados DESC;
```

![Consola de GuardDuty con hallazgos de credenciales comprometidas](capturas/gui-aws-guardduty.png)

Hallazgos de GuardDuty frecuentes:

| Hallazgo | Significado |
|---|---|
| `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` | Credenciales **de una instancia EC2** usadas desde fuera de AWS (robadas vía SSRF/IMDS) |
| `CredentialAccess:IAMUser/AnomalousBehavior` | Llamadas inusuales para esa identidad |
| `Discovery:IAMUser/AnomalousBehavior` | Enumeración anómala |
| `CryptoCurrency:EC2/BitcoinTool.B!DNS` | Instancia contactando con pools de minería |
| `Policy:IAMUser/RootCredentialUsage` | Uso de la cuenta raíz |
| `Stealth:IAMUser/CloudTrailLoggingDisabled` | CloudTrail desactivado |
| `Exfiltration:S3/AnomalousBehavior` | Descarga anómala de S3 |
| `AttackSequence:IAM/CompromisedCredentials` | (Extended Threat Detection) secuencia de ataque completa |

---

## 19.6 Respuesta a incidentes en AWS

```mermaid
flowchart LR
    A[🚨 Alerta] --> B[Identificar la identidad<br/>y el recurso]
    B --> C[Contener credenciales]
    B --> D[Contener instancias]
    C --> E[Investigar en CloudTrail<br/>todas las acciones]
    D --> F[Adquirir evidencias:<br/>snapshot EBS, memoria]
    E --> G[Erradicar persistencia:<br/>usuarios, claves, roles, recursos]
    F --> G
    G --> H[Recuperar y lecciones aprendidas]
```

### Contener credenciales comprometidas

```bash
# 1) Desactivar la clave de acceso (no borrarla aún: es evidencia)
$ aws iam update-access-key --user-name svc-backup --access-key-id AKIAEXAMPLEKEY12345 --status Inactive
# 2) Denegar todo al usuario de forma inmediata
$ aws iam put-user-policy --user-name svc-backup --policy-name DenyAll-IR \
    --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
# 3) Si es un ROL: las credenciales temporales ya emitidas siguen valiendo hasta que caduquen.
#    Revocar sesiones anteriores a "ahora" (equivale a "Revoke active sessions" en la consola):
$ aws iam put-role-policy --role-name AppRole --policy-name AWSRevokeOlderSessions --policy-document \
  '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-12-07T09:30:00Z"}}}]}'
# 4) Buscar persistencia creada por el atacante
$ aws iam list-users --query 'Users[?CreateDate>=`2026-12-06`].[UserName,CreateDate]'
```

### Aislar una instancia EC2

1. **No la apagues** (perderías la memoria). Etiquétala (`Estado=Cuarentena`, `Incidente=INC-0412`).
2. Cambia su Security Group por uno de **aislamiento** sin reglas de entrada ni salida (o solo hacia tu estación forense). Ojo: al ser con estado, las conexiones **ya establecidas y rastreadas** pueden seguir vivas tras cambiar el SG (por ejemplo, la sesión del C2); para cortarlas de inmediato, añade también una **NACL** de denegación en la subred (sin estado, corta todo el tráfico), teniendo en cuenta que afecta a todas las instancias de esa subred.
3. Desasocia el **instance profile** o revoca sus sesiones (como arriba).
4. Activa la **protección contra terminación**.
5. **Captura evidencias**: memoria (con SSM y herramientas como AVML/LiME), **snapshot de los volúmenes EBS**, metadatos, logs.
6. Analiza el snapshot montándolo en una instancia forense en una **cuenta de seguridad** aislada.

```bash
$ aws ec2 create-tags --resources i-0abc123 --tags Key=Estado,Value=Cuarentena Key=Incidente,Value=INC-0412
$ aws ec2 modify-instance-attribute --instance-id i-0abc123 --groups sg-0aislamiento
$ aws ec2 modify-instance-attribute --instance-id i-0abc123 --disable-api-termination
$ aws ec2 create-snapshot --volume-id vol-0def456 --description "INC-0412 evidencia WS web01" \
    --tag-specifications 'ResourceType=snapshot,Tags=[{Key=Incidente,Value=INC-0412}]'
```

> 🛡️ **Automatiza.** Muchas de estas acciones se pueden convertir en *runbooks* de **Systems Manager Automation** o funciones Lambda disparadas desde EventBridge cuando GuardDuty genera un hallazgo de severidad alta (cap. 28, SOAR). Ensaya con antelación: los permisos para responder deben existir **antes** del incidente (rol de respuesta en todas las cuentas).

## 19.7 Práctica integrada

> 🧪 **Práctica 19.1 — Línea base segura.** En tu cuenta de laboratorio: MFA en root, IAM Identity Center con un usuario, **CloudTrail** multirregión, **GuardDuty**, **Security Hub** con el estándar *AWS Foundational Security Best Practices*, **S3 Block Public Access** a nivel de cuenta e **IMDSv2 por defecto**. Ejecuta Prowler antes y después y compara.

> 🧪 **Práctica 19.2 — Generar y detectar.** Con un usuario IAM de pruebas sin privilegios:
> 1. Ejecuta **Stratus Red Team** (DataDog, open source), que reproduce técnicas de ataque en AWS de forma controlada (por ejemplo `aws.persistence.iam-create-admin-user`, `aws.defense-evasion.cloudtrail-stop`, `aws.exfiltration.ec2-share-ebs-snapshot`).
> 2. Busca cada técnica en CloudTrail (Athena o *Event history*) y en GuardDuty.
> 3. Escribe una regla para tu SIEM (o una regla de **EventBridge** que te envíe un correo vía SNS) para `StopLogging` y `CreateAccessKey`.
> 4. Limpia con `stratus cleanup --all`.

> 🧪 **Práctica 19.3 — CTF.** Resuelve **flAWS** y **flAWS2** (flaws.cloud, flaws2.cloud): retos gratuitos que enseñan los errores clásicos (buckets abiertos, metadatos, claves expuestas) y, en flAWS2, el lado del **defensor** analizando CloudTrail.

## Resumen

- **Multicuenta** con Organizations/Control Tower: Log Archive y Security Tooling separadas; **SCP** para proteger el registro y limitar regiones.
- **IAM**: SSO con Identity Center, **roles** y credenciales temporales, root bloqueado, cuidado con los permisos de **escalada** (`PassRole`, `CreatePolicyVersion`…), Access Analyzer.
- Red: subredes privadas, SG mínimos, endpoints, **Session Manager** en lugar de SSH, **IMDSv2 obligatorio**.
- Datos: **Block Public Access**, políticas de bucket con condiciones, KMS, Secrets Manager, Macie, Object Lock.
- Detección: **CloudTrail** (organización, inmutable) + **GuardDuty** + **Security Hub** + Config + Inspector; eventos clave para alertar.
- Respuesta: desactivar claves, **revocar sesiones de roles**, aislar con SG/NACL, snapshots, cuenta forense.

## Autoevaluación

1. ¿Por qué la cuenta de gestión de Organizations no debe alojar cargas de trabajo?
2. ¿Una SCP puede conceder permisos?
3. ¿Qué combinación de permisos permite escalar privilegios lanzando una instancia?
4. ¿Qué cambia IMDSv2 respecto a IMDSv1?
5. ¿Qué tres eventos de CloudTrail alertarías siempre como «desactivar defensas»?
6. Has desactivado la clave de acceso de un rol comprometido… ¿o no? ¿Qué hay que hacer con los roles?
7. ¿Por qué no hay que apagar una instancia comprometida inmediatamente?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque las SCP no se aplican a la cuenta de gestión y quien la controla controla toda la organización; debe tener el mínimo de recursos y accesos.
2. No: solo **limitan** el máximo de permisos; los permisos se conceden con políticas de identidad o de recurso.
3. `iam:PassRole` + `ec2:RunInstances` (lanzar una instancia con un rol privilegiado y usar sus credenciales).
4. IMDSv2 exige un **token de sesión** obtenido con una petición `PUT` y cabeceras específicas, lo que bloquea los SSRF típicos y limita el número de saltos.
5. `StopLogging`, `DeleteTrail`, `DeleteDetector` (también `UpdateTrail`, `PutEventSelectors`, `StopConfigurationRecorder`).
6. Los roles no tienen claves de acceso permanentes: hay que **revocar las sesiones activas** (política Deny con `aws:TokenIssueTime`), y corregir la causa (p. ej., la vulnerabilidad SSRF o la política de confianza).
7. Porque se perdería la **memoria volátil** (procesos, conexiones, claves, malware que solo reside en RAM); primero se aísla y se adquieren evidencias.
</details>

## Referencias

- AWS Security Reference Architecture (AWS SRA) y *AWS Security Incident Response Guide*.
- AWS Well-Architected, pilar de seguridad; AWS Foundational Security Best Practices.
- CIS Amazon Web Services Foundations Benchmark.
- Stratus Red Team: <https://stratus-red-team.cloud> · flAWS: <http://flaws.cloud> · Prowler.
- Rhino Security Labs, *AWS IAM Privilege Escalation Methods*.
- Guía de estudio oficial de **AWS Certified Security – Specialty**.
