# Capítulo 1. Qué es la ciberseguridad defensiva

**Nivel:** 🟢 Principiante · **Tiempo estimado:** 3 horas · **Certificaciones relacionadas:** ISC2 CC, CompTIA Security+ (dominio 1), SC-900

## Lo que aprenderás

- Qué protege la ciberseguridad y por qué existe.
- La **tríada CIA** (confidencialidad, integridad, disponibilidad) y sus «primos» (autenticidad, no repudio, trazabilidad).
- Los conceptos de **activo, amenaza, vulnerabilidad, riesgo e impacto**, y cómo se relacionan.
- Los principios de diseño seguro: **defensa en profundidad, mínimo privilegio, Zero Trust, separación de funciones**…
- Los tipos de **controles de seguridad** (preventivos, detectivos, correctivos…).
- Cómo es por dentro un **equipo azul**: roles, SOC, niveles N1/N2/N3, CSIRT, y qué hace cada uno en su día a día.

---

## 1.1 ¿Para qué sirve la ciberseguridad?

Hoy, casi todo lo que valoramos existe en forma digital: el dinero (cuentas bancarias), la salud (historias clínicas), la identidad (DNI electrónico, cuentas de correo), el trabajo (documentos, correos, sistemas de producción), las infraestructuras (electricidad, agua, transporte). Si alguien **roba, altera o bloquea** esa información, el daño es real: empresas que cierran, hospitales que desvían ambulancias, personas a las que vacían la cuenta.

La **ciberseguridad** es el conjunto de **personas, procesos y tecnologías** que protegen la información y los sistemas que la tratan frente a **daños, accesos no autorizados e interrupciones**.

> 📌 **Clave.** La ciberseguridad no es solo tecnología. Se suele hablar del trípode **Personas – Procesos – Tecnología**. Un cortafuegos carísimo no sirve de nada si un empleado entrega su contraseña por teléfono a un desconocido (personas) o si nadie revisa las alertas (procesos).

```mermaid
flowchart TB
    S((Seguridad))
    P[👥 Personas<br/>formación, concienciación,<br/>cultura, roles]
    PR[📋 Procesos<br/>políticas, procedimientos,<br/>respuesta a incidentes]
    T[🖥️ Tecnología<br/>firewalls, EDR, SIEM,<br/>cifrado, MFA]
    P --- S
    PR --- S
    T --- S
```

### Ofensiva vs. defensiva

| | Ciberseguridad **ofensiva** (Red Team) | Ciberseguridad **defensiva** (Blue Team) |
|---|---|---|
| Objetivo | Encontrar fallos antes que el atacante real | Prevenir, detectar, responder y recuperarse |
| Actividades típicas | Pentesting, Red Team, ingeniería social autorizada, *bug bounty* | Bastionado, monitorización, SOC, respuesta a incidentes, forense, *threat hunting*, arquitectura, gobierno |
| Pregunta que se hace | «¿Cómo entro?» | «¿Cómo evito que entren, cómo me entero si entran y cómo los echo?» |
| Ritmo | Proyectos con inicio y fin | Trabajo continuo 24/7 |

Existe también el **Purple Team**: rojos y azules trabajando juntos. El rojo ejecuta una técnica de ataque concreta; el azul comprueba si la detecta y, si no, mejora sus detecciones. Es una de las formas más eficaces de madurar una defensa.

> 💡 **Analogía.** El Red Team es el inspector que intenta colarse en el estadio sin entrada para ver si los controles funcionan. El Blue Team son los responsables de seguridad del estadio: diseñan los accesos, ponen cámaras, vigilan y actúan si alguien se cuela. El Purple Team es cuando el inspector y el jefe de seguridad repasan juntos la grabación para mejorar.

---

## 1.2 La tríada CIA

Todo en seguridad gira alrededor de tres propiedades que queremos proteger. En inglés se llaman **Confidentiality, Integrity, Availability** (CIA; nada que ver con la agencia). En español a veces verás **CID**.

![La tríada CIA](img/triada-cia.svg)

| Propiedad | Qué significa | Ejemplo de ataque contra ella | Controles típicos |
|---|---|---|---|
| **Confidencialidad** | Solo quien está autorizado puede **ver** la información | Robo de la base de datos de clientes; alguien lee tus correos | Cifrado, control de acceso, MFA, DLP, clasificación de la información |
| **Integridad** | La información **no se altera** sin autorización (y si se altera, se detecta) | Cambiar el IBAN de una factura; modificar notas en el sistema académico | Hashes, firmas digitales, control de cambios, permisos de escritura, registros de auditoría |
| **Disponibilidad** | La información y los sistemas **están accesibles** cuando se necesitan | Ransomware que cifra los servidores; ataque DDoS a la web | Copias de seguridad, redundancia, protección anti-DDoS, planes de continuidad |

> 💡 **Analogía.** Piensa en tu historia clínica en el hospital:
> - **Confidencialidad:** que tu vecino no pueda leerla.
> - **Integridad:** que nadie cambie «alérgico a la penicilina» por «sin alergias».
> - **Disponibilidad:** que cuando llegues a urgencias el médico pueda consultarla *ya*.
>
> Si falla cualquiera de las tres, puedes acabar muy mal. Y fíjate en que la tercera es tan importante como la primera: un hospital con los sistemas cifrados por ransomware no puede atenderte.

### Propiedades adicionales

- **Autenticidad**: saber que algo o alguien es quien dice ser (que el correo viene realmente de tu banco).
- **No repudio**: que alguien no pueda negar haber hecho algo (una firma digital en un contrato).
- **Trazabilidad** (*accountability*): poder saber **quién hizo qué y cuándo** (los registros o *logs*).
- **Privacidad**: protección de los datos personales y del derecho de las personas a controlarlos (RGPD).

El modelo **AAA** describe cómo se controla el acceso:

1. **Autenticación** (*Authentication*): ¿quién eres? → contraseña, huella, token MFA.
2. **Autorización** (*Authorization*): ¿qué puedes hacer? → permisos, roles.
3. **Auditoría / Contabilidad** (*Accounting*): ¿qué has hecho? → registros.

> 💡 **Analogía del hotel.** En la recepción te piden el DNI (**autenticación**). Te dan una tarjeta que abre tu habitación y el gimnasio, pero no la de otros huéspedes (**autorización**). La cerradura registra cada vez que entras (**auditoría**).

---

## 1.3 Activos, amenazas, vulnerabilidades y riesgo

Estos cinco conceptos son el vocabulario básico de cualquier conversación de seguridad. Confundirlos es el error número uno de quien empieza.

| Concepto | Definición sencilla | Ejemplo en casa | Ejemplo en una empresa |
|---|---|---|---|
| **Activo** | Algo que tiene valor y hay que proteger | Tus joyas, tu portátil | Base de datos de clientes, servidor de correo, reputación |
| **Amenaza** | Algo o alguien que puede causar daño | Un ladrón, un incendio | Un grupo de ransomware, un empleado descontento, una inundación |
| **Vulnerabilidad** | Debilidad que la amenaza puede aprovechar | Una ventana sin cerrar | Un servidor sin parchear, contraseñas débiles, empleados sin formación |
| **Explotación / Ataque** | Aprovechar la vulnerabilidad | El ladrón entra por la ventana | El atacante usa el fallo del servidor para entrar |
| **Impacto** | El daño si ocurre | Pérdida de las joyas | Multa del RGPD, días sin facturar, pérdida de clientes |
| **Riesgo** | Posibilidad de que una amenaza explote una vulnerabilidad y cause un impacto | «Es bastante probable que entren por esa ventana y me roben» | «Probabilidad alta de ransomware por RDP expuesto, impacto crítico» |

La fórmula clásica (simplificada) es:

```
Riesgo = Probabilidad × Impacto
```

donde la **probabilidad** depende de la amenaza (¿hay alguien interesado y capaz?) y de la vulnerabilidad (¿qué fácil es?), y el **impacto** depende del valor del activo.

```mermaid
flowchart LR
    A[👤 Amenaza<br/>atacante] -->|explota| V[🕳️ Vulnerabilidad<br/>RDP expuesto sin MFA]
    V -->|afecta a| AC[💎 Activo<br/>servidores de la empresa]
    AC -->|provoca| I[💥 Impacto<br/>ransomware, 2 semanas parados]
    C[🛡️ Control<br/>VPN + MFA + parche] -.reduce.-> V
    C2[💾 Control<br/>backups offline] -.reduce.-> I
```

### ¿Qué hacemos con un riesgo?

Ante un riesgo identificado hay cuatro opciones (todas válidas según el caso):

| Estrategia | Qué es | Ejemplo |
|---|---|---|
| **Mitigar / reducir** | Aplicar controles para bajar probabilidad o impacto | Poner MFA, parchear, hacer copias |
| **Transferir / compartir** | Que otro asuma parte del impacto | Contratar un ciberseguro, externalizar a un proveedor |
| **Evitar** | Dejar de hacer la actividad que genera el riesgo | Retirar un servicio obsoleto que no se puede proteger |
| **Aceptar** | Asumirlo conscientemente (y documentarlo) | El coste del control supera el impacto posible |

> ⚠️ **Cuidado.** «Aceptar» un riesgo no es «ignorarlo». Aceptar significa que **la dirección**, informada, decide asumirlo y queda **por escrito**. Ignorar un riesgo que nadie ha analizado es negligencia.

El **riesgo residual** es el que queda después de aplicar los controles. Nunca es cero: la seguridad perfecta no existe. El objetivo es que el riesgo residual esté por debajo del **apetito de riesgo** de la organización.

---

## 1.4 Principios de diseño seguro

Estos principios aparecen en todos los marcos, exámenes y entrevistas. Aprende sus nombres y, sobre todo, su sentido.

### Defensa en profundidad

Varias capas de protección **independientes**, para que si una falla, otra pare el ataque. Es el castillo que viste en el prólogo: foso, muralla, guardias, puerta con llave, vigías y libro de visitas.

```mermaid
flowchart LR
    subgraph Capas
    direction LR
    P[Políticas y<br/>concienciación] --> F[Perímetro<br/>firewall, WAF] --> R[Red interna<br/>segmentación, IDS] --> H[Host<br/>EDR, parches] --> APP[Aplicación<br/>autenticación] --> D[Datos<br/>cifrado, backups]
    end
```

> 💡 **Analogía del queso suizo** (modelo de James Reason). Cada capa de defensa es una loncha de queso con agujeros (vulnerabilidades). Un accidente solo ocurre si los agujeros de **todas** las lonchas se alinean. Cuantas más lonchas, más difícil que se alineen.

### Mínimo privilegio (*least privilege*)

Cada usuario, programa o servicio debe tener **solo los permisos que necesita**, **solo durante el tiempo que los necesita**. El contable no necesita ser administrador del servidor; el servicio web no necesita leer la carpeta de nóminas.

### *Need to know* (necesidad de saber)

Variante del anterior aplicada a la información: aunque tengas «nivel» para ver algo, solo lo ves si lo necesitas para tu trabajo.

### Separación de funciones (*separation of duties*)

Ninguna persona debe poder completar sola una operación crítica. Quien crea un proveedor en el ERP no debe ser quien aprueba sus pagos. Quien escribe el código no debería ser quien lo despliega en producción sin revisión.

### Zero Trust («confianza cero»)

**Nunca confíes, verifica siempre.** Antes se asumía que lo que estaba «dentro» de la red de la empresa era de fiar. Zero Trust asume que **la red ya está comprometida** y verifica **cada acceso**: identidad, estado del dispositivo, contexto (ubicación, hora, riesgo). Lo veremos a fondo en el capítulo 33.

> 💡 **Analogía.** El modelo antiguo es un edificio con un guardia en la puerta: una vez dentro, puedes entrar en cualquier despacho. Zero Trust es un edificio donde **cada puerta** tiene lector de tarjeta y comprueba si hoy, a esta hora y desde este pasillo, tienes motivo para entrar.

### Otros principios importantes

| Principio | Idea | Ejemplo |
|---|---|---|
| **Seguro por defecto** (*secure by default*) | La configuración inicial debe ser la segura | Un router que obliga a cambiar la contraseña al arrancar |
| **Fallo seguro** (*fail secure / fail safe*) | Si algo falla, que falle hacia el lado seguro | Si el sistema de autenticación cae, nadie entra (no «todos entran») |
| **Mínima superficie de ataque** | Cuanto menos expuesto, menos riesgo | Desinstalar servicios que no se usan, cerrar puertos |
| **Simplicidad** (*KISS*) | Lo complejo es difícil de proteger | Menos reglas de firewall, pero entendibles |
| **Seguridad por oscuridad no basta** | Ocultar no es proteger | Cambiar el puerto de SSH no sustituye a usar claves |
| **Mediación completa** | Comprobar permisos en cada acceso, no solo el primero | Validar el token en cada petición a la API |
| **Diseño abierto** (principio de Kerckhoffs) | La seguridad no debe depender de que el diseño sea secreto | Los algoritmos de cifrado son públicos; la clave, secreta |
| **Asumir la brecha** (*assume breach*) | Diseña pensando que el atacante ya está dentro | Segmentar, monitorizar movimientos internos |

---

## 1.5 Tipos de controles de seguridad

Un **control** es cualquier medida que reduce un riesgo. Se clasifican de dos formas, y en exámenes como Security+ te pedirán ambas.

### Por su naturaleza (categoría)

| Categoría | Qué es | Ejemplos |
|---|---|---|
| **Técnico** (lógico) | Implementado con tecnología | Firewall, cifrado, MFA, antivirus |
| **Administrativo** (de gestión) | Políticas, procedimientos, personas | Política de contraseñas, formación, análisis de riesgos, contratos |
| **Físico** | Protege el entorno físico | Cerraduras, cámaras, tornos, extintores, CPD con control de acceso |
| **Operativo** | Ejecutado por personas en el día a día | Revisión de logs, gestión de parches, guardia de seguridad |

### Por su función (tipo)

| Tipo | Cuándo actúa | Ejemplos |
|---|---|---|
| **Preventivo** | Antes: evita que ocurra | MFA, firewall, parches, bloqueo de USB |
| **Detectivo** | Durante: avisa de que ocurre | IDS, SIEM, alarmas, revisión de logs |
| **Correctivo** | Después: corrige el daño | Restaurar copia, reinstalar, aislar un equipo |
| **Disuasorio** | Desanima al atacante | Carteles de «zona videovigilada», avisos legales al iniciar sesión |
| **Compensatorio** | Sustituye a otro que no se puede aplicar | No se puede parchear un sistema antiguo → se aísla en una VLAN con firewall |
| **Directivo** | Indica lo que se debe hacer | Políticas, normas, procedimientos |
| **De recuperación** | Devuelve a la normalidad | Plan de continuidad, sitio de respaldo |

> 📌 **Clave.** Un buen programa de seguridad **equilibra** prevención, detección y respuesta. La prevención al 100 % no existe, así que la detección y la respuesta son imprescindibles. Esa es precisamente la esencia del trabajo defensivo.

![Prevenir, detectar, responder, recuperar](img/ciclo-defensa.svg)

---

## 1.6 El ciclo de la defensa: NIST CSF en una página

El marco más usado en el mundo para organizar la defensa es el **NIST Cybersecurity Framework (CSF) 2.0** (publicado en febrero de 2024). Lo veremos en detalle en el capítulo 5, pero conviene conocer ya sus **seis funciones**, porque estructuran todo el trabajo del Blue Team:

| Función | Pregunta | Ejemplos de actividades | Capítulos del libro |
|---|---|---|---|
| **GOVERN** (Gobernar) | ¿Quién decide, con qué estrategia y qué riesgo aceptamos? | Políticas, roles, gestión de riesgos, cadena de suministro | 35 |
| **IDENTIFY** (Identificar) | ¿Qué tenemos y qué riesgos corre? | Inventario de activos, análisis de riesgos, gestión de vulnerabilidades | 5, 32 |
| **PROTECT** (Proteger) | ¿Cómo evitamos que ocurra? | Identidades, MFA, bastionado, cifrado, formación, backups | 7–24, 33, 34 |
| **DETECT** (Detectar) | ¿Cómo nos enteramos? | SIEM, EDR, IDS, monitorización continua, *hunting* | 14, 25–27, 30 |
| **RESPOND** (Responder) | ¿Qué hacemos cuando pasa? | Gestión de incidentes, análisis, contención, comunicación | 28, 29, 31 |
| **RECOVER** (Recuperar) | ¿Cómo volvemos a la normalidad? | Restauración, continuidad, lecciones aprendidas | 34 |

---

## 1.7 El equipo azul por dentro

### El SOC (Security Operations Center)

El **SOC** es el «centro de vigilancia» de la seguridad: un equipo (propio o externalizado) que **monitoriza 24/7** los sistemas de la organización, analiza alertas y responde a incidentes.

![Un día en el SOC](img/soc-niveles.svg)

```mermaid
flowchart LR
    F[Fuentes<br/>firewalls, EDR, AD,<br/>nube, correo] -->|logs| SIEM[(SIEM)]
    SIEM -->|alertas| N1[👩‍💻 Analista N1<br/>triaje]
    N1 -->|falso positivo| C[Cerrar y<br/>ajustar regla]
    N1 -->|incidente real| N2[🧑‍💻 Analista N2<br/>investigación]
    N2 -->|complejo/grave| N3[🕵️ N3 / IR / Hunting<br/>respuesta avanzada, forense]
    N3 --> M[🛠️ Ingeniería de<br/>detección: nuevas reglas]
    M --> SIEM
```

| Rol | Qué hace | Nivel aproximado | Certificaciones típicas |
|---|---|---|---|
| **Analista SOC N1** (Tier 1) | Vigila la consola, hace el **triaje** de alertas (¿es real o falso positivo?), escala lo relevante, sigue *playbooks* | 🟡 | Security+, CySA+, BTL1, SC-200 |
| **Analista SOC N2** (Tier 2) | Investiga a fondo los incidentes escalados, correlaciona fuentes, contiene, recomienda | 🟠 | CySA+, GCIH, CCD, BTL2 |
| **Analista N3 / Incident Responder** | Gestiona incidentes graves, forense, *threat hunting*, coordina la respuesta | 🔴 | GCIH, GCFA, GCFE, GNFA |
| **Threat Hunter** | Busca proactivamente atacantes que han burlado las alertas | 🔴 | GCFA, GCTI, OSDA |
| **Ingeniero de detección** | Crea y mantiene reglas, reduce falsos positivos, *detection-as-code* | 🟠→🔴 | GCDA, SC-200, Splunk/Elastic certs |
| **Analista de CTI** (inteligencia de amenazas) | Estudia a los atacantes, sus técnicas e indicadores | 🟠→🔴 | GCTI, CTIA |
| **Ingeniero de seguridad / arquitecto** | Diseña e implanta controles (firewalls, EDR, IAM, cloud) | 🟠→🔴 | AZ-500, SC-100, AWS Security, CCSP, CISSP |
| **Analista de malware** | Desmonta muestras maliciosas para entender qué hacen | 🔴 | GREM |
| **Analista forense** (DFIR) | Recupera y analiza evidencias de equipos, memoria, red | 🔴 | GCFE, GCFA, GNFA, EnCE |
| **GRC** (gobierno, riesgo y cumplimiento) | Políticas, auditorías, normativa (ISO 27001, ENS, NIS2) | 🟠→🔴 | ISO 27001 LI/LA, CISA, CISM, CRISC |
| **CISO** | Responsable máximo de seguridad, estrategia y presupuesto | 🔴 | CISSP, CISM, experiencia |

### CSIRT y CERT

Un **CSIRT** (*Computer Security Incident Response Team*) es el equipo especializado en **responder** a incidentes. Muchas veces el SOC detecta y el CSIRT responde; en organizaciones pequeñas son el mismo equipo. **CERT** es un término histórico (marca registrada de Carnegie Mellon) que se usa casi como sinónimo.

En España, los CSIRT de referencia son:

- **INCIBE-CERT**: ciudadanos y empresas privadas (y operadores esenciales privados). Teléfono de ayuda **017**.
- **CCN-CERT** (Centro Criptológico Nacional): sector público. Publica las guías **CCN-STIC**, imprescindibles para bastionado y el Esquema Nacional de Seguridad.
- **ESPDEF-CERT**: Ministerio de Defensa.

### Un día de trabajo de un analista N1 (ejemplo real simplificado)

| Hora | Actividad |
|---|---|
| 08:00 | Relevo de turno: leer las notas del turno de noche, incidentes abiertos. |
| 08:15 | Revisar la cola de alertas del SIEM ordenadas por gravedad. |
| 08:30 | Alerta: «Inicio de sesión desde país inusual para usuario `jgarcia`». Compruebas: viaje de trabajo documentado en el calendario → **falso positivo**, se documenta. |
| 09:10 | Alerta: «Correo con adjunto `.iso` entregado a 14 buzones». Revisas el adjunto en *sandbox* → malicioso. **Escalas** a N2, purgas el correo de los buzones según el *playbook*. |
| 10:30 | Alerta de EDR: «`powershell.exe` con argumento codificado en Base64». Decodificas, ves que descarga un script de Internet → aíslas el equipo con el EDR, escalas. |
| 12:00 | Reunión breve con ingeniería de detección: una regla genera 300 falsos positivos al día; propones una exclusión. |
| 13:00–16:00 | Más triaje, documentación de tickets, lectura de boletines de amenazas (INCIBE, CISA KEV). |

> 📌 **Clave.** El trabajo de N1 es sobre todo **triaje y documentación**. La habilidad más valiosa no es saber comandos raros: es **razonar con método** («¿qué evidencia tengo? ¿qué es lo normal aquí? ¿qué falta por comprobar?») y **escribir bien** lo que has hecho.

### Métricas que verás en un SOC

| Métrica | Significado | Por qué importa |
|---|---|---|
| **MTTD** (*Mean Time To Detect*) | Tiempo medio desde que empieza un ataque hasta que se detecta | Cuanto antes, menos daño |
| **MTTR** (*Mean Time To Respond/Remediate*) | Tiempo medio hasta contener o resolver | Mide la eficacia de la respuesta |
| **Dwell time** | Tiempo que el atacante permanece sin ser detectado | Los informes del sector lo sitúan en torno a 10–16 días de mediana en los últimos años, frente a más de 200 hace una década |
| **Tasa de falsos positivos** | % de alertas que no eran reales | Muchos falsos positivos = fatiga de alertas = se escapan los reales |
| **Cobertura ATT&CK** | % de técnicas del atacante que puedes detectar | Mide la madurez de la detección |

---

## 1.8 Terminología esencial que usarás todos los días

| Término | Significado |
|---|---|
| **Evento** | Cualquier suceso observable (un inicio de sesión, una conexión). La mayoría son normales. |
| **Alerta** | Un evento (o conjunto) que una regla considera sospechoso. |
| **Incidente** | Un evento confirmado que compromete (o amenaza) la seguridad. |
| **Falso positivo (FP)** | Alerta que salta pero no es un ataque. |
| **Falso negativo (FN)** | Ataque real que **no** genera alerta. El peor caso. |
| **Verdadero positivo (TP)** | Alerta correcta sobre un ataque real. |
| **IOC** (*Indicator of Compromise*) | Pista técnica de un compromiso: un hash de fichero, una IP, un dominio. |
| **IOA** (*Indicator of Attack*) | Comportamiento que indica un ataque en curso (p. ej., volcar la memoria de LSASS). |
| **TTP** | Tácticas, Técnicas y Procedimientos: el «modo de trabajar» de un atacante. |
| **APT** (*Advanced Persistent Threat*) | Atacante sofisticado, con recursos y paciencia (a menudo estatal). |
| **Exploit** | Código o técnica que aprovecha una vulnerabilidad. |
| **Zero-day (0-day)** | Vulnerabilidad desconocida por el fabricante, sin parche. |
| **CVE** | Identificador público de una vulnerabilidad (p. ej., CVE-2021-44228, Log4Shell). |
| **Superficie de ataque** | Todo lo que un atacante puede intentar atacar. |
| **Bastionado** (*hardening*) | Configurar un sistema para reducir su superficie de ataque. |
| **Movimiento lateral** | Saltar de un equipo comprometido a otros dentro de la red. |
| **Persistencia** | Mecanismo del atacante para mantener el acceso tras reinicios. |
| **Exfiltración** | Sacar datos de la organización. |
| **C2** (*Command and Control*) | Servidor desde el que el atacante controla los equipos infectados. |

![Matriz de confusión de las alertas](img/matriz-confusion.svg)

---

## 1.9 Por qué atacan: motivaciones y tipos de atacante

Entender **quién** ataca y **por qué** te ayuda a priorizar. No es lo mismo defender una panadería que un ministerio.

| Tipo de actor | Motivación | Capacidad | Ejemplo típico |
|---|---|---|---|
| **Ciberdelincuentes** | Dinero | Media–alta, muy organizados (Ransomware-as-a-Service) | Ransomware, robo de tarjetas, fraude BEC |
| **Estados / APT** | Espionaje, sabotaje, influencia | Muy alta | Robo de propiedad intelectual, ataques a infraestructuras |
| **Hacktivistas** | Ideología | Baja–media | DDoS, defacement de webs, filtraciones |
| **Insiders** (internos) | Venganza, dinero, error | Variable, pero con acceso legítimo | Empleado que se lleva la base de clientes |
| **Script kiddies** | Diversión, reputación | Baja | Escaneos masivos, herramientas descargadas |
| **Competidores** | Ventaja comercial | Variable | Espionaje industrial |

> 💡 **Analogía.** La mayoría de los ataques son como los ladrones que van **probando picaportes** por la calle: no te buscan a ti, buscan la puerta abierta. Por eso lo básico (parches, MFA, copias) detiene la mayor parte de los ataques. Los APT son otra cosa: son ladrones profesionales que han estudiado *tu* casa durante meses.

---

## 1.10 Ética y marco legal del defensor

Como defensor tendrás acceso a información muy sensible: correos, navegación, datos personales. Por eso:

- **Actúa solo dentro de tu autorización.** Que *puedas* leer el correo de un directivo no significa que *debas*.
- **Cadena de custodia:** las evidencias se manejan de forma que puedan usarse ante un juez (capítulo 29).
- **Privacidad:** el RGPD también aplica a la monitorización de empleados; debe ser proporcionada e informada.
- **Notificación:** según la normativa (RGPD, NIS2, ENS, DORA), ciertos incidentes deben notificarse a autoridades en plazos cortos (por ejemplo, 72 horas para brechas de datos personales en el RGPD; alerta temprana en 24 horas en NIS2).
- **Códigos éticos** de las certificaciones (ISC2, ISACA, EC-Council): si los incumples, pierdes la certificación.

---

## 1.11 Práctica guiada: piensa como defensor

> 🧪 **Práctica 1.1 — Inventario y riesgos de tu propia casa digital.** Sin herramientas, solo con papel:
> 1. Haz una lista de tus **activos** digitales (cuentas de correo, banco, móvil, portátil, fotos, router…).
> 2. Para cada uno, anota una **amenaza** realista y una **vulnerabilidad** (p. ej., «correo» → «phishing» → «uso la misma contraseña que en otras webs»).
> 3. Valora probabilidad e impacto de 1 a 5 y multiplica.
> 4. Para los tres riesgos más altos, propone un **control** y clasifícalo (técnico/administrativo/físico; preventivo/detectivo/correctivo).
>
> Ejemplo de tabla resultado:
>
> | Activo | Amenaza | Vulnerabilidad | P | I | Riesgo | Control propuesto | Tipo |
> |---|---|---|---|---|---|---|---|
> | Correo personal | Phishing / relleno de credenciales | Contraseña reutilizada, sin MFA | 4 | 5 | 20 | Gestor de contraseñas + MFA con app | Técnico, preventivo |
> | Fotos familiares | Ransomware, robo del portátil | Sin copia de seguridad | 3 | 5 | 15 | Copia 3-2-1 (nube + disco externo) | Técnico, correctivo |
> | Router de casa | Acceso remoto de un atacante | Contraseña por defecto, firmware viejo | 2 | 4 | 8 | Cambiar contraseña, actualizar, desactivar WPS/UPnP | Técnico, preventivo |

> 🧪 **Práctica 1.2 — Comprueba si tus datos se han filtrado.** Entra en <https://haveibeenpwned.com> e introduce tu correo. Verás en qué filtraciones públicas aparece. Si aparece, cambia esa contraseña en todos los sitios donde la reutilizaras y activa MFA. *Has hecho tu primera respuesta a incidente.*

> 🧪 **Práctica 1.3 — Tu primer «log».** En Windows, abre **Visor de eventos** (`eventvwr.msc`) → *Registros de Windows* → *Seguridad*. Busca eventos con ID **4624** (inicio de sesión correcto) y **4625** (fallido). En Linux, ejecuta:
>
> ```bash
> $ journalctl -n 20
> $ sudo journalctl _COMM=sshd --since today
> ```
>
> No te preocupes si no entiendes todo: lo verás en los capítulos 7 y 9. Lo importante es que veas que **el sistema lo apunta todo**: es el «libro de visitas» del castillo.

![Primer vistazo a los logs de Linux](capturas/journalctl-primer-vistazo.svg)

---

## Resumen

- La ciberseguridad protege la **confidencialidad, integridad y disponibilidad** de la información combinando **personas, procesos y tecnología**.
- **Riesgo = probabilidad × impacto**; se mitiga, transfiere, evita o acepta (por escrito).
- Principios clave: **defensa en profundidad, mínimo privilegio, separación de funciones, Zero Trust, asumir la brecha**.
- Los controles pueden ser técnicos, administrativos o físicos, y preventivos, detectivos o correctivos (entre otros).
- El Blue Team se organiza en torno a un **SOC** con niveles N1–N3, más perfiles especializados (detección, CTI, DFIR, cloud, GRC).
- El NIST CSF 2.0 organiza la defensa en **Gobernar, Identificar, Proteger, Detectar, Responder y Recuperar**.

## Autoevaluación

1. Un atacante cambia el número de cuenta en las facturas que envía tu empresa. ¿Qué propiedad de la tríada CIA se ve afectada principalmente?
2. Diferencia entre **amenaza** y **vulnerabilidad** con un ejemplo propio.
3. Un sistema industrial antiguo no admite parches; lo aíslas en una red separada con un firewall. ¿Qué tipo de control es?
4. ¿Qué es peor para un SOC, un falso positivo o un falso negativo? ¿Por qué ambos son un problema?
5. ¿Qué significa que la dirección «acepte» un riesgo? ¿Qué debe quedar documentado?
6. Ordena las funciones del NIST CSF 2.0 y pon una actividad de cada una.
7. ¿Qué hace un analista N1 cuando una alerta resulta ser un verdadero positivo grave?

<details>
<summary><strong>Soluciones</strong></summary>

1. **Integridad** (y, como consecuencia, puede haber impacto económico).
2. Amenaza: el agente que puede causar daño (un ladrón, un grupo de ransomware). Vulnerabilidad: la debilidad que aprovecha (una puerta sin cerrar, un servidor sin parchear).
3. **Compensatorio** (y técnico, preventivo). Sustituye al parche que no se puede aplicar.
4. El **falso negativo** es peor: un ataque real pasa desapercibido. Pero los falsos positivos en exceso generan **fatiga de alertas** y hacen que los analistas acaben ignorando alertas reales.
5. Que, conociendo el riesgo, decide asumirlo sin más controles. Debe documentarse el riesgo, el análisis, la justificación, quién lo acepta y la fecha de revisión.
6. Gobernar (políticas), Identificar (inventario), Proteger (MFA), Detectar (SIEM), Responder (contención), Recuperar (restauración de copias).
7. Sigue el *playbook*: toma las acciones iniciales permitidas (p. ej., aislar el equipo), documenta y **escala** a N2/IR con toda la información recogida.
</details>

## Referencias y para saber más

- NIST, *Cybersecurity Framework 2.0* (2024): <https://www.nist.gov/cyberframework>
- ISC2, *Certified in Cybersecurity (CC)* — formación gratuita oficial: <https://www.isc2.org/certifications/cc>
- CompTIA *Security+ SY0-701 Exam Objectives*.
- INCIBE, *Guías para empresas*: <https://www.incibe.es/empresas>
- CCN-CERT, *Guías CCN-STIC*: <https://www.ccn-cert.cni.es>
- Ross Anderson, *Security Engineering*, 3.ª ed. (disponible gratis en la web del autor).
