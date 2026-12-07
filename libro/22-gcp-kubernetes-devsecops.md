# Capítulo 22. Google Cloud, contenedores, Kubernetes y DevSecOps

**Nivel:** 🟠 Avanzado · **Tiempo estimado:** 16 horas · **Certificaciones relacionadas:** Google Professional Cloud Security Engineer, **CKS** (Certified Kubernetes Security Specialist), CKA, KCSA, GIAC GCSA (Cloud Security Automation), Certified DevSecOps Professional (CDP)

## Lo que aprenderás

- Lo esencial de la seguridad en **Google Cloud (GCP)**: jerarquía, IAM, Organization Policies, VPC Service Controls, Cloud Audit Logs, Security Command Center.
- **Contenedores**: qué son, en qué se diferencian de las VMs, riesgos de imágenes y de ejecución.
- **Kubernetes**: arquitectura, superficie de ataque, **RBAC**, *Pod Security Standards*, *Network Policies*, secretos, **audit logs**, detección en tiempo de ejecución con **Falco**.
- **DevSecOps**: seguridad en el ciclo de vida del software (SDLC), *shift left*, **SAST, SCA, DAST, IaC scanning, secretos**, **cadena de suministro** (SBOM, firmas, SLSA) y seguridad de pipelines CI/CD.

---

## Parte A — Google Cloud

## 22.1 Conceptos y controles de GCP

| Concepto | Descripción |
|---|---|
| **Organización → carpetas → proyectos** | Jerarquía de recursos; las políticas se **heredan** hacia abajo |
| **Cloud Identity / Google Workspace** | Directorio de usuarios y grupos |
| **IAM** | *Principal* + **rol** (básico, predefinido o personalizado) + recurso. Evita los **roles básicos** (`Owner`, `Editor`, `Viewer`), demasiado amplios |
| **Service accounts** | Identidades de cargas de trabajo. **Evita las claves JSON** de service account (desactívalas por política) y usa *Workload Identity Federation* (OIDC) o la identidad adjunta al recurso |
| **Organization Policy Service** | *Guardrails*: p. ej., `iam.disableServiceAccountKeyCreation`, `iam.allowedPolicyMemberDomains` (solo identidades de tu dominio), `storage.publicAccessPrevention`, `compute.vmExternalIpAccess`, `gcp.resourceLocations` |
| **VPC Service Controls** | Perímetros alrededor de servicios (BigQuery, Cloud Storage…) que impiden la **exfiltración** aunque se roben credenciales |
| **Cloud Audit Logs** | *Admin Activity* (siempre activos, gratuitos), *Data Access* (hay que activarlos), *System Event*, *Policy Denied* |
| **Security Command Center (SCC)** | CSPM, detección de amenazas (*Event Threat Detection*, *Container Threat Detection*), vulnerabilidades, rutas de ataque |
| **Google Security Operations** (antes Chronicle) | SIEM/SOAR de Google, lenguaje **YARA-L** para reglas |
| **IAP** (*Identity-Aware Proxy*) | Acceso a aplicaciones y VMs sin VPN (modelo BeyondCorp/ZTNA) |
| **Cloud Armor**, **Cloud KMS**, **Secret Manager**, **Binary Authorization** | WAF/anti-DDoS, claves, secretos, solo desplegar imágenes firmadas |

```bash
# ¿Quién tiene roles básicos en un proyecto?
$ gcloud projects get-iam-policy mi-proyecto --flatten="bindings[].members" \
    --filter="bindings.role:(roles/owner OR roles/editor)" --format="table(bindings.role, bindings.members)"
# Claves de service accounts (deberían ser cero)
$ gcloud iam service-accounts keys list --iam-account=app@mi-proyecto.iam.gserviceaccount.com --managed-by=user
# Eventos sensibles en Admin Activity
$ gcloud logging read 'protoPayload.methodName=("SetIamPolicy" OR "google.iam.admin.v1.CreateServiceAccountKey")' \
    --freshness=7d --format="table(timestamp, protoPayload.authenticationInfo.principalEmail, protoPayload.methodName, resource.labels.project_id)"
```

> 🔍 **Eventos a vigilar en GCP:** `SetIamPolicy` (cambios de permisos, especialmente concesión de `roles/owner` o a cuentas externas), `CreateServiceAccountKey`, `google.iam.admin.v1.CreateServiceAccount`, cambios en *sinks* de logs (`DeleteSink`, `UpdateSink`), desactivación de APIs de seguridad, buckets que pasan a `allUsers`, `compute.instances.insert` de máquinas grandes o con GPU, `SetMetadata` añadiendo claves SSH.

---

## Parte B — Contenedores y Kubernetes

## 22.2 Contenedores

Un **contenedor** empaqueta una aplicación con sus dependencias y se ejecuta **aislado** usando funciones del kernel de Linux: **namespaces** (qué ve: procesos, red, ficheros, usuarios) y **cgroups** (cuánto consume), más **capabilities**, **seccomp** y **AppArmor/SELinux** (qué puede hacer).

| | Máquina virtual | Contenedor |
|---|---|---|
| Aislamiento | Hipervisor, kernel propio | **Comparte el kernel del host** |
| Arranque | Minutos | Segundos o menos |
| Tamaño | GB | MB |
| Escape | Muy difícil | Más fácil si está mal configurado (privilegiado, montajes del host, kernel vulnerable) |

> 💡 **Analogía.** Las VMs son **casas independientes** en una urbanización; los contenedores son **pisos de un mismo edificio**: comparten cimientos y estructura (el kernel). Un vecino que rompe una pared maestra (escape del contenedor) puede entrar en los demás pisos.

### Errores comunes en contenedores

| Error | Riesgo | Corrección |
|---|---|---|
| Ejecutar como **root** | Escape más fácil, más impacto | `USER 10001` en el Dockerfile; `runAsNonRoot: true` |
| `--privileged` | Acceso total al host | Nunca en producción; añadir solo las *capabilities* necesarias |
| Montar `/var/run/docker.sock` o `/` del host | Control del host | Evitar |
| Imágenes **grandes y desactualizadas** | Cientos de CVE | Imágenes mínimas (**distroless**, Alpine, Chainguard/Wolfi), reconstruir a menudo |
| **Secretos en la imagen** o en variables de entorno en claro | Fuga al publicar la imagen | Gestor de secretos, *build secrets* |
| `latest` como etiqueta | No reproducible, imagen cambiante | Fijar por **digest** (`@sha256:…`) |
| Registros públicos sin verificar | Imágenes maliciosas (minería) | Registros privados, imágenes firmadas, escaneo |

```dockerfile
# Dockerfile endurecido (multi-stage, sin root, imagen mínima)
FROM golang:1.23 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /app ./cmd/app

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /app /app
USER nonroot:nonroot
ENTRYPOINT ["/app"]
```

```bash
# Escanear una imagen (Trivy: vulnerabilidades, secretos, malas configuraciones)
$ trivy image --severity HIGH,CRITICAL registry.empresa.local/web:1.4.2
# Generar el SBOM de una imagen
$ syft registry.empresa.local/web:1.4.2 -o spdx-json > sbom.spdx.json
$ grype sbom:sbom.spdx.json
```

![Trivy encontrando vulnerabilidades en una imagen](capturas/trivy-imagen.svg)

## 22.3 Arquitectura de Kubernetes y su superficie de ataque

![Arquitectura de Kubernetes y sus puntos de ataque](img/kubernetes-ataque.svg)

| Componente | Función | Riesgo si se compromete |
|---|---|---|
| **kube-apiserver** | Puerta de entrada de todo (API REST) | Control total del clúster |
| **etcd** | Base de datos de todo el estado, **incluidos los Secrets** | Robo de todos los secretos |
| **kubelet** (en cada nodo, puerto 10250) | Ejecuta los pods | Ejecución de comandos en contenedores si permite acceso anónimo |
| **Pods / contenedores** | Las aplicaciones | Punto de entrada habitual (vulnerabilidad de la app) |
| **Service accounts** | Identidad de los pods (token montado en `/var/run/secrets/kubernetes.io/serviceaccount/`) | Con permisos RBAC excesivos, el atacante controla el clúster desde un pod |
| **Dashboard** y paneles expuestos | Gestión | Casos de clústeres expuestos usados para minería (Tesla, 2018) |

Ruta típica de ataque: vulnerabilidad en la app → shell en el pod → leer el token de la service account → consultar la API → si tiene permisos para crear pods, crear un **pod privilegiado** que monta el sistema de ficheros del nodo → escape al nodo → credenciales de la nube del nodo (IMDS) → nube.

## 22.4 Controles de seguridad de Kubernetes

| Control | Qué hace | Ejemplo |
|---|---|---|
| **RBAC** | Permisos por *Role/ClusterRole* + *RoleBinding* | Nada de `cluster-admin` para aplicaciones; cuidado con verbos `*`, `create pods`, `get secrets`, `escalate`, `bind`, `impersonate` |
| **automountServiceAccountToken: false** | No montar el token si el pod no usa la API | En la mayoría de pods |
| **Pod Security Admission** (*Pod Security Standards*: `privileged`, `baseline`, **`restricted`**) | Impide pods peligrosos por namespace | `pod-security.kubernetes.io/enforce: restricted` |
| **securityContext** | `runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities: drop: ["ALL"]`, `seccompProfile: RuntimeDefault` | Ver ejemplo |
| **NetworkPolicy** | Firewall entre pods (por defecto, **todos hablan con todos**) | Denegar por defecto y permitir lo necesario (requiere CNI compatible: Calico, Cilium) |
| **Secrets** | Cifrado en reposo en etcd (KMS), o gestores externos (External Secrets, Vault, CSI) | |
| **Políticas de admisión** | **Kyverno**, **OPA Gatekeeper** o *ValidatingAdmissionPolicy* nativa: solo imágenes de registros de confianza/firmadas, sin `latest`, con límites… | |
| **API server** | Privado o con lista de IPs; autenticación con el IdP (OIDC); **audit logging** activado | |
| **Nodos** | SO mínimo (Bottlerocket, COS, Talos), actualizados; IMDS bloqueado desde pods (o IMDSv2 con *hop limit* 1); Workload Identity (IRSA/EKS Pod Identity, Entra Workload ID, GKE Workload Identity) | |
| **Actualizaciones** | Versiones soportadas de Kubernetes (cada versión ~14 meses de soporte) | |

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: tienda
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: denegar-todo, namespace: tienda }
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: web, namespace: tienda }
spec:
  replicas: 2
  selector: { matchLabels: { app: web } }
  template:
    metadata: { labels: { app: web } }
    spec:
      automountServiceAccountToken: false
      containers:
      - name: web
        image: registry.empresa.local/web@sha256:3f1d...e9a2
        securityContext:
          runAsNonRoot: true
          readOnlyRootFilesystem: true
          allowPrivilegeEscalation: false
          capabilities: { drop: ["ALL"] }
          seccompProfile: { type: RuntimeDefault }
        resources:
          limits: { cpu: "500m", memory: "256Mi" }
```

```bash
# ¿Qué puede hacer esta service account?
$ kubectl auth can-i --list --as=system:serviceaccount:tienda:default -n tienda
# ¿Quién es cluster-admin?
$ kubectl get clusterrolebindings -o json | jq -r '.items[] | select(.roleRef.name=="cluster-admin") | .metadata.name + " → " + ([.subjects[]?.name] | join(", "))'
# Pods privilegiados en todo el clúster
$ kubectl get pods -A -o json | jq -r '.items[] | select(.spec.containers[].securityContext.privileged==true) | .metadata.namespace + "/" + .metadata.name'
# Auditoría con kube-bench (CIS Kubernetes Benchmark) y escaneo con Kubescape (NSA/CISA, MITRE)
$ kube-bench run --targets node
$ kubescape scan framework nsa
```

## 22.5 Detección en Kubernetes

| Fuente | Qué detecta |
|---|---|
| **Audit logs del API server** | Quién hizo qué en la API: `create pods/exec`, lectura de `secrets`, creación de `clusterrolebindings`, pods privilegiados, uso de tokens anónimos |
| **Falco** (CNCF) | Comportamiento en tiempo de ejecución vía eBPF: shell en contenedor, lectura de ficheros sensibles, conexiones salientes inesperadas, escritura en directorios binarios, montaje del sistema de ficheros del host |
| **Servicios gestionados** | GuardDuty EKS Protection/Runtime, Defender for Containers, GKE Threat Detection / SCC |
| **Escáneres** | Trivy Operator, Kubescape |

```yaml
# Regla Falco: shell interactiva dentro de un contenedor
- rule: Terminal shell in container
  desc: Se ha abierto una shell con terminal en un contenedor
  condition: >
    spawned_process and container and shell_procs and proc.tty != 0
    and container_entrypoint
  output: >
    Shell en contenedor (usuario=%user.name contenedor=%container.name imagen=%container.image.repository
    pod=%k8s.pod.name ns=%k8s.ns.name cmd=%proc.cmdline)
  priority: NOTICE
  tags: [container, shell, mitre_execution]
```

> 📌 **MITRE ATT&CK** incluye una matriz de **Containers**, y Microsoft publica la **Threat Matrix for Kubernetes**: úsalas para mapear tus detecciones.

---

## Parte C — DevSecOps y cadena de suministro

## 22.6 Seguridad en el ciclo de vida del software

**DevSecOps** integra la seguridad en **cada fase** del desarrollo y la operación, de forma **automatizada**, en lugar de una auditoría al final (*shift left*… y también *shield right*: proteger y observar en producción).

![Pipeline DevSecOps con controles en cada fase](img/devsecops-pipeline.svg)

| Fase | Controles | Herramientas (ejemplos open source / comerciales) |
|---|---|---|
| **Planificar/diseñar** | Requisitos de seguridad, **modelado de amenazas** | OWASP ASVS, Threat Dragon, STRIDE |
| **Programar** | Formación, *linters* de seguridad en el IDE, **pre-commit** de secretos | Semgrep, SonarLint, **gitleaks**, **trufflehog** |
| **Repositorio** | Protección de ramas, revisión obligatoria, **commits firmados**, MFA, *secret scanning* y *push protection* | GitHub Advanced Security, GitLab Ultimate |
| **Build/CI** | **SAST** (análisis estático), **SCA** (dependencias vulnerables y licencias), **IaC scanning**, escaneo de imágenes, **SBOM**, firma de artefactos | Semgrep, CodeQL, SonarQube; Dependabot, Renovate, OSV-Scanner, Snyk; **Checkov**, **Trivy**, KICS; Syft; **Cosign/Sigstore** |
| **Test** | **DAST** (análisis dinámico), pruebas de API, *fuzzing* | **OWASP ZAP**, Nuclei, Burp Suite |
| **Release/despliegue** | Políticas de admisión (solo artefactos firmados y aprobados), gestión de secretos, entornos protegidos | Kyverno, Binary Authorization, Vault |
| **Operar** | WAF, RASP, CNAPP, detección en runtime, logs | Falco, CNAPP |
| **Monitorizar/responder** | Gestión de vulnerabilidades, *bug bounty*, respuesta | DefectDojo, Dependency-Track |

```bash
# Secretos en el repositorio (incluido el historial)
$ gitleaks git -v .
# SAST multiprograma
$ semgrep scan --config p/owasp-top-ten --config p/secrets .
# Dependencias vulnerables
$ osv-scanner scan -r .
# Infraestructura como código (Terraform, Kubernetes, Dockerfile, CloudFormation…)
$ checkov -d ./infra --compact --quiet
$ trivy config ./infra
# DAST básico contra un entorno de pruebas
$ docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://staging.empresa.local
```

Ejemplo de hallazgo de Checkov en Terraform:

```hcl
resource "aws_s3_bucket_public_access_block" "informes" {
  bucket                  = aws_s3_bucket.informes.id
  block_public_acls       = false   # ← CKV_AWS_53: debería ser true
  block_public_policy     = false   # ← CKV_AWS_54
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

## 22.7 Ataques a la cadena de suministro del software

| Caso | Año | Qué pasó |
|---|---|---|
| **SolarWinds (SUNBURST)** | 2020 | Compromiso del **sistema de build**: puerta trasera firmada distribuida a ~18.000 clientes |
| **Codecov** | 2021 | Script de subida modificado robaba variables de entorno (secretos) de miles de pipelines CI |
| **Log4Shell** | 2021 | Vulnerabilidad crítica en una **dependencia** omnipresente: ¿dónde la uso? (SBOM) |
| **3CX** | 2023 | Cadena de suministro **doble**: un software comprometido llevó a comprometer otro |
| **xz-utils (CVE-2024-3094)** | 2024 | Un «mantenedor» construyó confianza durante años e insertó una puerta trasera en una librería de compresión usada por OpenSSH en algunas distribuciones; detectada por casualidad por un ingeniero que notó 500 ms de retraso |
| **Paquetes maliciosos en npm/PyPI** (*typosquatting*, dependency confusion, mantenedores comprometidos, gusanos como **Shai-Hulud** en npm, 2025) | Continuo | Robo de credenciales de desarrolladores y de CI |
| **Acciones de GitHub comprometidas** (`tj-actions/changed-files`, 2025) | 2025 | Una acción popular modificada volcaba secretos de los pipelines en los logs |

### Defensas de la cadena de suministro

| Medida | Detalle |
|---|---|
| **SBOM** (*Software Bill of Materials*) en **SPDX** o **CycloneDX** | Inventario de componentes de cada artefacto; obligatorio en contratos con el Gobierno de EE. UU. y exigido por el **Cyber Resilience Act** europeo (CRA) para productos con elementos digitales |
| **Firmas y atestaciones** | **Sigstore/Cosign** (firma sin claves con OIDC), atestaciones de *provenance* |
| **SLSA** (*Supply-chain Levels for Software Artifacts*) | Niveles de garantía del proceso de build (builds aislados, reproducibles, con procedencia verificable) |
| **Fijar dependencias** | *Lockfiles*, versiones exactas, **acciones de CI fijadas por SHA** (no por etiqueta) |
| **Repositorios internos/proxys** de paquetes | Artifactory, Nexus; bloquear paquetes recién publicados (*cooldown*) o sin reputación |
| **Seguridad del CI/CD** | Mínimo privilegio en tokens (`permissions:` en GitHub Actions), **OIDC** en lugar de secretos de larga duración hacia la nube, *runners* efímeros, no ejecutar workflows de PR de forks con secretos (`pull_request_target` con cuidado), revisión de cambios en los workflows |
| **OpenSSF Scorecard** | Puntuación de prácticas de seguridad de proyectos open source que usas |
| **VEX** (*Vulnerability Exploitability eXchange*) | Indica si una vulnerabilidad de un componente afecta realmente al producto |

```yaml
# GitHub Actions endurecido: permisos mínimos, acciones fijadas por SHA, OIDC hacia AWS
name: build
on: [push]
permissions:
  contents: read
  id-token: write          # solo para obtener el token OIDC
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683   # v4.2.2 fijada por SHA
      - uses: aws-actions/configure-aws-credentials@<sha-fijado>            # sin access keys
        with:
          role-to-assume: arn:aws:iam::111122223333:role/gha-deploy-web
          aws-region: eu-south-2
      - run: trivy fs --exit-code 1 --severity CRITICAL .
```

> 📌 **Clave.** La política de confianza del rol de AWS (u otra nube) para OIDC **debe restringir el `sub`** (repositorio, rama, entorno): `"token.actions.githubusercontent.com:sub": "repo:empresa/web:environment:produccion"`. Sin esa condición, **cualquier repositorio de GitHub** podría asumir tu rol.

## 22.8 Práctica integrada

> 🧪 **Práctica 22.1 — Clúster de laboratorio.** Crea un clúster local con **kind** o **k3d**, despliega una aplicación vulnerable (por ejemplo, de **Kubernetes Goat** o un pod con una shell), e instala **Falco** con Helm. Ejecuta `kubectl exec -it` en el pod y comprueba la alerta. Aplica *Pod Security Admission* `restricted` al namespace e intenta desplegar un pod privilegiado: debe fallar. Ejecuta **kube-bench** y **Kubescape**.

> 🧪 **Práctica 22.2 — Pipeline DevSecOps.** En un repositorio de prueba en GitHub (o GitLab), añade un workflow que ejecute **gitleaks**, **Semgrep**, **OSV-Scanner**, **Checkov** y **Trivy**, genere un **SBOM** con Syft y **firme la imagen** con Cosign. Introduce a propósito un secreto falso, una dependencia vulnerable y un Terraform con un bucket público, y comprueba que el pipeline **falla**.

> 🧪 **Práctica 22.3 — GCP.** En un proyecto de prueba: aplica las Organization Policies `iam.disableServiceAccountKeyCreation` y `storage.publicAccessPrevention`, activa SCC (nivel estándar), crea un bucket e intenta hacerlo público; revisa los Cloud Audit Logs del intento.

## Resumen

- **GCP**: jerarquía organización/carpetas/proyectos, IAM sin roles básicos, **sin claves de service account**, Organization Policies, **VPC Service Controls**, Cloud Audit Logs, SCC.
- **Contenedores** comparten kernel: sin root, sin privilegiados, imágenes mínimas fijadas por digest, escaneo y SBOM.
- **Kubernetes**: proteger API server y etcd, **RBAC mínimo**, tokens no montados, **Pod Security `restricted`**, **NetworkPolicies** de denegación por defecto, políticas de admisión, audit logs, **Falco**.
- **DevSecOps**: controles automatizados en cada fase: secretos, **SAST, SCA, IaC, DAST**, imágenes; *shift left* y *shield right*.
- **Cadena de suministro**: SBOM, firmas (Sigstore), **SLSA**, dependencias y acciones fijadas, CI/CD con mínimo privilegio y **OIDC con `sub` restringido**.

## Autoevaluación

1. ¿Por qué se recomienda deshabilitar la creación de claves de service account en GCP?
2. ¿Qué diferencia de aislamiento hay entre una VM y un contenedor?
3. ¿Qué permisos RBAC son especialmente peligrosos en Kubernetes?
4. ¿Qué ocurre con la comunicación entre pods si no hay NetworkPolicies?
5. ¿Qué es un SBOM y para qué sirvió durante Log4Shell?
6. ¿Por qué fijar las acciones de GitHub por SHA y no por etiqueta?
7. ¿Qué condición es imprescindible en un rol cloud que confía en el OIDC de GitHub Actions?

<details>
<summary><strong>Soluciones</strong></summary>

1. Porque son credenciales de larga duración que se filtran fácilmente (repositorios, portátiles); hay alternativas sin secretos (identidad adjunta, Workload Identity Federation).
2. La VM tiene su propio kernel aislado por el hipervisor; el contenedor **comparte el kernel** del host, aislado por namespaces/cgroups, lo que hace más probable un escape si está mal configurado.
3. `create pods` (y `pods/exec`), `get/list secrets`, `escalate`, `bind`, `impersonate`, comodines `*`, y `cluster-admin` en general.
4. Todos los pods pueden comunicarse con todos (red plana), facilitando el movimiento lateral.
5. Es el inventario de componentes de un software; permitió responder rápidamente a «¿qué aplicaciones incluyen log4j y en qué versión?».
6. Porque una etiqueta se puede mover a otro commit (por un atacante que comprometa la acción); el SHA es inmutable.
7. Restringir el **`sub`** (repositorio, rama o entorno concretos) y el `aud`; sin ello, cualquier repositorio podría asumir el rol.
</details>

## Referencias

- Google Cloud, *Security foundations blueprint* y *Enterprise foundations*.
- Kubernetes, *Security Checklist* y *Pod Security Standards*; NSA/CISA, *Kubernetes Hardening Guide*.
- CIS Kubernetes Benchmark; CIS Docker Benchmark; OWASP Kubernetes Top 10.
- Liz Rice, *Container Security* (O'Reilly).
- OWASP DevSecOps Guideline, OWASP SAMM, NIST SP 800-218 (SSDF).
- SLSA: <https://slsa.dev> · Sigstore: <https://www.sigstore.dev> · OpenSSF Scorecard.
- Kubernetes Goat (Madhu Akula); Falco: <https://falco.org>
