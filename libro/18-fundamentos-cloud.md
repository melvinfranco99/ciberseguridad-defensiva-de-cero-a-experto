# Capítulo 18. Fundamentos de seguridad en la nube

**Nivel:** 🟢 Básico → 🟡 Intermedio · **Tiempo estimado:** 8 horas · **Certificaciones relacionadas:** CCSK v5 (CSA), CCSP (ISC2), AWS Cloud Practitioner, AZ-900, SC-900, Google Cloud Digital Leader

## Lo que aprenderás

- Qué es la nube (NIST SP 800-145): características, **IaaS/PaaS/SaaS**, modelos de despliegue.
- El **modelo de responsabilidad compartida**: qué protege el proveedor y qué te toca a ti.
- Por qué en la nube **la identidad es el nuevo perímetro**.
- Los **errores más comunes** que provocan incidentes en la nube.
- Los pilares de la seguridad cloud: identidad, red, datos, registro, postura, cargas de trabajo.
- Siglas del mercado: **CSPM, CWPP, CNAPP, CIEM, CASB, SSPM, DSPM**.
- Marcos: **CSA CCM**, **CIS Benchmarks** de nube, Well-Architected, ENS para la nube.
- Tabla de **equivalencias AWS ↔ Azure ↔ GCP** que usarás en los capítulos siguientes.

> 💡 **Analogía.** Pasar a la nube es como **mudarse de una casa propia a un piso de alquiler en un edificio con conserje**. El propietario (proveedor) se ocupa de los cimientos, la estructura, la portería y el ascensor. Pero **si dejas tu puerta abierta o das copias de la llave a cualquiera, el conserje no puede hacer nada**. Y además, en este edificio, la llave de tu piso también abre el trastero, el garaje y el buzón: perder la llave (credenciales) es perderlo todo.

---

## 18.1 ¿Qué es la nube?

El NIST define la nube por cinco características: **autoservicio bajo demanda**, **acceso amplio por red**, **recursos compartidos** (*multi-tenant*), **elasticidad rápida** y **servicio medido** (pago por uso).

| Modelo de servicio | Tú gestionas | Ejemplos |
|---|---|---|
| **IaaS** (infraestructura) | SO, aplicaciones, datos, configuración de red | AWS EC2, Azure VM, Google Compute Engine |
| **PaaS** (plataforma) | Aplicación, datos, configuración del servicio | Azure App Service, AWS Lambda, Google Cloud Run, bases de datos gestionadas (RDS, Azure SQL) |
| **SaaS** (software) | Datos, usuarios, configuración | Microsoft 365, Google Workspace, Salesforce, Slack |

| Modelo de despliegue | Descripción |
|---|---|
| **Pública** | Infraestructura del proveedor compartida (AWS, Azure, GCP, OCI…) |
| **Privada** | Nube dedicada a una organización (on-premises con VMware/OpenStack, o alojada) |
| **Híbrida** | Combinación de ambas, conectadas |
| **Multinube** | Varios proveedores públicos |
| **Soberana** | Nubes con garantías de residencia y control jurisdiccional en la UE (opciones soberanas de los grandes proveedores y de proveedores europeos) |

---

## 18.2 El modelo de responsabilidad compartida

![Modelo de responsabilidad compartida](img/responsabilidad-compartida.svg)

| Capa | On-premises | IaaS | PaaS | SaaS |
|---|---|---|---|---|
| **Datos y su clasificación** | 🧑 Tú | 🧑 Tú | 🧑 Tú | 🧑 **Tú** |
| **Identidades y accesos** | 🧑 | 🧑 | 🧑 | 🧑 **Tú** |
| **Dispositivos de los usuarios** | 🧑 | 🧑 | 🧑 | 🧑 |
| **Aplicación** | 🧑 | 🧑 | 🧑 / ☁️ | ☁️ |
| **Controles de red** | 🧑 | 🧑 | 🧑 / ☁️ | ☁️ |
| **Sistema operativo** | 🧑 | 🧑 | ☁️ | ☁️ |
| **Hosts físicos, red física, CPD** | 🧑 | ☁️ | ☁️ | ☁️ |

> 📌 **Clave.** En **todos** los modelos, **los datos, las identidades y los accesos son siempre tu responsabilidad**. Gartner lleva años repitiendo que la gran mayoría de los fallos de seguridad en la nube se deben al **cliente**, sobre todo por configuraciones incorrectas y gestión deficiente de identidades.

---

## 18.3 La identidad es el nuevo perímetro

En la nube, **todo se gestiona mediante APIs**. Quien tenga credenciales válidas con permisos suficientes puede crear, borrar o leer cualquier cosa **desde cualquier lugar de Internet**, sin pasar por tu firewall.

```mermaid
flowchart LR
    subgraph Antes["🏢 On-premises"]
      A1[Atacante] -->|tiene que entrar| FW[🧱 Firewall] --> R1[Red interna] --> S1[Servidores]
    end
    subgraph Ahora["☁️ Nube"]
      A2[Atacante con<br/>credenciales robadas] -->|HTTPS a la API pública| API[🔑 API del proveedor] --> S2[Todos los recursos<br/>que permita la identidad]
    end
```

Consecuencias prácticas:

- **MFA resistente a phishing** para todas las personas, especialmente administradores.
- **Sin claves de acceso de larga duración** (*access keys*, secretos de *service principal*) si se puede evitar: usar **identidades gestionadas**, **roles**, **federación de identidades de carga de trabajo** (OIDC) y credenciales temporales.
- **Mínimo privilegio** y revisión de permisos (CIEM).
- **Cuentas de emergencia** (*break-glass*) protegidas y vigiladas.
- **Proteger la cuenta raíz / Global Admin** como el Tier 0 de la nube.
- **Secretos fuera del código** (repositorios públicos escaneados por bots en minutos).

---

## 18.4 Los errores que causan los incidentes

| Error | Ejemplo | Consecuencia |
|---|---|---|
| **Almacenamiento público** | Bucket S3 / contenedor Blob / bucket GCS con acceso anónimo | Fuga masiva de datos (es el clásico: millones de registros expuestos) |
| **Credenciales expuestas** | Claves de AWS en GitHub, en una imagen Docker pública, en una app móvil | Minería de criptomonedas en minutos, robo de datos, ransomware cloud |
| **Permisos excesivos** | `AdministratorAccess` / `Owner` a todo el mundo; `*:*` en políticas | Escalada y movimiento lateral |
| **Servicios expuestos** | RDP/SSH/bases de datos con `0.0.0.0/0` | Fuerza bruta, explotación |
| **Sin registro** | CloudTrail/Activity Log no activos o no retenidos | No se puede investigar |
| **Metadatos de instancia** | SSRF que lee credenciales del **IMDS** (`169.254.169.254`) | Robo de credenciales del rol (caso **Capital One**, 2019) |
| **Falta de MFA** en consolas y SaaS | Campaña contra clientes de **Snowflake** (2024): credenciales robadas por *infostealers*, sin MFA | Robo de datos de cientos de millones de personas |
| **Recursos olvidados** | Snapshots públicos, VMs de pruebas sin parchear, DNS colgando (*subdomain takeover*) | Puertas traseras |
| **Gestión de claves y cifrado** | Claves sin rotar, compartidas | |
| **Confianza excesiva entre cuentas/inquilinos** | Roles con *trust* a cuentas externas sin condiciones, apps multiinquilino con permisos amplios | Compromiso entre entornos |

> 🔍 **Detección.** Los atacantes en la nube suelen hacer, tras obtener credenciales: `GetCallerIdentity` (¿quién soy?), enumerar (`List*`, `Describe*`, `Get*` en masa), crear claves o usuarios nuevos (persistencia), cambiar políticas, desactivar el registro (`StopLogging`, `DeleteTrail`), lanzar instancias grandes (minería), copiar o compartir snapshots, descargar datos de buckets. Los capítulos 19–21 muestran cómo detectarlo en cada proveedor.

---

## 18.5 Pilares de la seguridad en la nube

| Pilar | Qué incluye | Ejemplos de servicios |
|---|---|---|
| **1. Organización y gobierno** | Estructura de cuentas/suscripciones/proyectos, políticas preventivas centralizadas (*guardrails*), etiquetado | AWS Organizations + SCP, Azure Management Groups + Azure Policy, GCP Organization Policies |
| **2. Identidad y acceso** | SSO, MFA, roles, mínimo privilegio, PIM/JIT, identidades de cargas de trabajo | IAM Identity Center, Entra ID + PIM, Cloud IAM |
| **3. Red** | Segmentación (VPC/VNet), grupos de seguridad, endpoints privados, firewalls, WAF, anti-DDoS | Security Groups, NSG, Azure Firewall, Private Link, Cloud Armor |
| **4. Datos** | Clasificación, cifrado (KMS, BYOK/HYOK), copias inmutables, DLP | KMS, Key Vault, Cloud KMS, Macie, Purview |
| **5. Registro y detección** | Logs de la API (plano de control), de datos, de red; detección de amenazas | CloudTrail + GuardDuty, Activity Log + Defender for Cloud, Cloud Audit Logs + Security Command Center |
| **6. Postura (CSPM)** | Detectar configuraciones incorrectas frente a benchmarks | Security Hub, Defender CSPM, SCC; herramientas open source (Prowler, ScoutSuite) |
| **7. Cargas de trabajo** | Protección de VMs, contenedores, *serverless* (CWPP) | Defender for Servers/Containers, GuardDuty Runtime, Inspector |
| **8. Infraestructura como código** | Plantillas versionadas y revisadas; escaneo antes del despliegue | Terraform, Bicep, CloudFormation + Checkov, tfsec/Trivy |
| **9. Resiliencia** | Copias en otra cuenta/región, inmutables; recuperación ante desastres | AWS Backup (*vault lock*), Azure Backup (inmutable), cap. 34 |

---

## 18.6 Las siglas del mercado

| Sigla | Nombre | Qué hace |
|---|---|---|
| **CSPM** | *Cloud Security Posture Management* | Detecta configuraciones incorrectas y riesgos de cumplimiento |
| **CWPP** | *Cloud Workload Protection Platform* | Protege VMs, contenedores y funciones (antimalware, vulnerabilidades, runtime) |
| **CIEM** | *Cloud Infrastructure Entitlement Management* | Analiza permisos efectivos y propone mínimo privilegio |
| **CNAPP** | *Cloud-Native Application Protection Platform* | Une CSPM + CWPP + CIEM + seguridad de código/IaC; prioriza **rutas de ataque** |
| **DSPM** | *Data Security Posture Management* | Descubre y clasifica datos sensibles en la nube, y quién puede acceder |
| **CASB** | *Cloud Access Security Broker* | Visibilidad y control del uso de SaaS (shadow IT, DLP), p. ej., Defender for Cloud Apps |
| **SSPM** | *SaaS Security Posture Management* | Postura de configuración de SaaS (M365, Salesforce, Google Workspace…) |
| **CDR** | *Cloud Detection and Response* | Detección y respuesta específicas para la nube |

Ejemplos de CNAPP: Microsoft Defender for Cloud, Wiz, Palo Alto Prisma Cloud, CrowdStrike Falcon Cloud Security, Orca, Sysdig, Aqua, Tenable Cloud Security, SentinelOne Cloud.

---

## 18.7 Marcos y referencias de buenas prácticas

| Marco | Uso |
|---|---|
| **CSA Cloud Controls Matrix (CCM v4)** y CAIQ | Catálogo de controles cloud y cuestionario para evaluar proveedores |
| **CSA Security Guidance v5** | Base de la certificación **CCSK** |
| **CIS Foundations Benchmarks** (AWS, Azure, GCP, M365, Google Workspace…) | Comprobaciones concretas de configuración |
| **AWS Well-Architected (pilar de seguridad)**, **Azure Well-Architected / Microsoft Cloud Security Benchmark (MCSB)**, **Google Cloud Architecture Framework** | Guías de cada proveedor |
| **ISO/IEC 27017** (controles cloud) y **27018** (datos personales en la nube) | Certificaciones de proveedores |
| **ENS** (España): **CCN-STIC 823** (seguridad en entornos cloud) y guías por proveedor; servicios cloud cualificados en el catálogo **CPSTIC** | Obligatorio para el sector público |
| **EUCS** (esquema europeo de certificación cloud) y **C5** (Alemania), **SecNumCloud** (Francia) | Certificación de proveedores |
| **DORA** | Riesgo de terceros TIC (incluida la nube) en el sector financiero |

---

## 18.8 Equivalencias entre proveedores

Esta tabla será tu «diccionario» en los capítulos 19 (AWS), 20 (Azure) y 22 (GCP):

| Concepto | AWS | Azure | GCP |
|---|---|---|---|
| Contenedor de recursos / facturación | **Cuenta** (bajo una *Organization*, en OU) | **Suscripción** (bajo *Management Groups*), **grupos de recursos** | **Proyecto** (bajo carpetas y la *Organization*) |
| Directorio de identidades | IAM + **IAM Identity Center** | **Microsoft Entra ID** | Cloud Identity / Google Workspace |
| Permisos | Políticas IAM (JSON), roles | **Azure RBAC** (roles) + roles de Entra ID | IAM (roles en recursos) |
| Guardrails preventivos | **SCP**, RCP | **Azure Policy** | **Organization Policy** |
| Identidad de una VM/función | **Rol IAM** (instance profile) | **Managed Identity** | **Service Account** |
| Red virtual | **VPC** | **VNet** | **VPC** (global) |
| Firewall de instancia | **Security Group** | **NSG** | **Firewall rules** (VPC) |
| Registro de la API (plano de control) | **CloudTrail** | **Activity Log** (+ logs de Entra ID) | **Cloud Audit Logs** |
| Flujos de red | VPC Flow Logs | VNet Flow Logs | VPC Flow Logs |
| Detección de amenazas | **GuardDuty** | **Defender for Cloud** | **Security Command Center** (Event Threat Detection) |
| Agregador de hallazgos / CSPM | **Security Hub** | **Defender for Cloud** (CSPM) | **Security Command Center** |
| SIEM nativo | Security Lake (+ OpenSearch/terceros) | **Microsoft Sentinel** | **Google Security Operations** (Chronicle) |
| Claves | **KMS**, CloudHSM | **Key Vault**, Managed HSM | **Cloud KMS**, Cloud HSM |
| Secretos | **Secrets Manager**, Parameter Store | **Key Vault** | **Secret Manager** |
| Almacenamiento de objetos | **S3** | **Blob Storage** | **Cloud Storage** |
| Metadatos de instancia | IMDS (`169.254.169.254`, **IMDSv2**) | IMDS (`169.254.169.254`, cabecera `Metadata: true`) | Metadata server (`metadata.google.internal`, cabecera `Metadata-Flavor: Google`) |
| WAF | AWS WAF | Azure WAF (Front Door / App Gateway) | Cloud Armor |
| Contenedores gestionados | EKS | AKS | GKE |

## 18.9 Práctica integrada

> 🧪 **Práctica 18.1 — Cuentas de laboratorio seguras.** Crea cuentas gratuitas de AWS (Free Tier), Azure (cuenta gratuita) y GCP (créditos de prueba). **Antes de nada**, en cada una:
> 1. Activa **MFA** en la cuenta raíz / administrador (mejor con una llave FIDO2).
> 2. Configura **alertas de presupuesto** (por ejemplo, 10 €): es tu sistema de detección de credenciales robadas más barato.
> 3. Crea un usuario administrativo personal y **deja de usar la cuenta raíz**.
> 4. Verifica que el registro de auditoría está activo (CloudTrail / Activity Log / Admin Activity logs).
> 5. Apunta todo en un documento: es la base de los capítulos 19–22.

> 🧪 **Práctica 18.2 — Postura en un vistazo.** Ejecuta **Prowler** (open source, soporta AWS, Azure, GCP, Kubernetes y M365) contra tu cuenta de laboratorio y revisa el informe HTML: ¿cuántos hallazgos críticos tiene una cuenta recién creada?
> ```bash
> $ pipx install prowler
> $ prowler aws --compliance cis_3.0_aws -M html     # o: prowler azure --az-cli-auth / prowler gcp
> ```

## Resumen

- Nube = autoservicio, red, multiinquilino, elasticidad, pago por uso; **IaaS/PaaS/SaaS**.
- **Responsabilidad compartida**: datos, identidades y accesos siempre son **tuyos**.
- **La identidad es el perímetro**: MFA, credenciales temporales, mínimo privilegio, cuidar la cuenta raíz.
- Incidentes típicos: **almacenamiento público, credenciales expuestas, permisos excesivos, servicios expuestos, falta de MFA y de registro, SSRF a metadatos**.
- Pilares: gobierno, identidad, red, datos, registro/detección, postura, cargas, IaC, resiliencia.
- Siglas: **CSPM, CWPP, CIEM, CNAPP, DSPM, CASB, SSPM, CDR**.

## Autoevaluación

1. En un SaaS como Microsoft 365, ¿de qué eres siempre responsable?
2. ¿Por qué se dice que la identidad es el nuevo perímetro?
3. ¿Qué es el IMDS y por qué es peligroso un SSRF en la nube?
4. ¿Qué diferencia hay entre CSPM y CWPP?
5. ¿Cuál es el equivalente de un Security Group de AWS en Azure?
6. ¿Por qué una alerta de presupuesto es un control de seguridad?

<details>
<summary><strong>Soluciones</strong></summary>

1. De los **datos**, las **identidades y accesos**, los dispositivos de los usuarios y la configuración del servicio.
2. Porque los recursos se gestionan mediante APIs accesibles desde Internet: quien tenga credenciales con permisos puede actuar sin atravesar el firewall de la red.
3. Es el servicio de metadatos de la instancia, que entrega (entre otras cosas) las **credenciales temporales** del rol de la VM; un SSRF permite al atacante pedirle esas credenciales a través de la aplicación.
4. CSPM evalúa la **configuración** del entorno cloud; CWPP protege las **cargas de trabajo** (VMs, contenedores, funciones) en ejecución.
5. El **NSG** (*Network Security Group*).
6. Porque el abuso de credenciales robadas (minería, recursos masivos) se manifiesta en un aumento repentino del gasto: es una detección barata y efectiva.
</details>

## Referencias

- NIST SP 800-145 (*The NIST Definition of Cloud Computing*), SP 800-210 (control de acceso en la nube).
- Cloud Security Alliance: *Security Guidance v5*, *Cloud Controls Matrix v4*, *Top Threats to Cloud Computing*.
- CIS Benchmarks para AWS, Azure, GCP.
- CCN-CERT, *CCN-STIC 823 Seguridad en entornos cloud*.
- Prowler: <https://github.com/prowler-cloud/prowler>
