# Capítulo 35. Gobierno, riesgo y cumplimiento (GRC)

**Nivel:** 🟡 Intermedio → 🔴 Experto · **Tiempo estimado:** 12 horas · **Certificaciones relacionadas:** **ISO/IEC 27001 Lead Implementer / Lead Auditor**, **CISM**, **CISA** (ISACA), **CRISC**, **CISSP**, CGEIT, Certificación de Auditor del ENS (CCN), CDPSE e IAPP CIPP/E (privacidad)

## Lo que aprenderás

- Qué es el **gobierno** de la ciberseguridad: estrategia, roles (**CISO**, comités), políticas y métricas.
- **Gestión de riesgos**: identificar, analizar (cualitativo y cuantitativo: **FAIR**), tratar y aceptar; **ISO/IEC 27005**, **MAGERIT** y **PILAR**.
- **ISO/IEC 27001:2022** y **27002:2022**: el SGSI, la Declaración de Aplicabilidad y los 93 controles.
- **Esquema Nacional de Seguridad (ENS, RD 311/2022)**: categorías, medidas, perfiles de cumplimiento, certificación.
- **NIS2**, **DORA**, **RGPD/LOPDGDD**, **Cyber Resilience Act**, **AI Act**: qué exigen.
- **SOC 2**, **PCI DSS 4.0**, **NIST CSF 2.0** como marco de referencia común.
- **Gestión de terceros** (cadena de suministro), **auditoría**, políticas y concienciación.
- Cómo **comunicar con la dirección**.

> 💡 **Analogía.** Si la parte técnica de la ciberseguridad son los **ingenieros de un barco** (motores, bombas, radares), el GRC es el **puente de mando**: decide el rumbo (estrategia), conoce el mapa de arrecifes (riesgos), cumple las normas de navegación (regulación), lleva el cuaderno de bitácora (evidencias) y pasa las inspecciones de la capitanía (auditorías). Un barco con motores perfectos pero sin nadie en el puente acaba en las rocas.

---

## 35.1 Gobierno de la ciberseguridad

| Elemento | Contenido |
|---|---|
| **Estrategia** | Alineada con los objetivos de negocio; prioridades a 2–3 años; presupuesto |
| **Roles y responsabilidades** | **Consejo/dirección** (responsable último: NIS2 hace responsables personalmente a los órganos de dirección y exige su formación), **CISO** / Responsable de Seguridad, **Responsable del Sistema**, **Responsable de la Información y de los Servicios** (ENS), **DPO/DPD** (RGPD), propietarios de activos y de riesgos |
| **Comité de seguridad** | Seguimiento periódico, decisiones de riesgo, coordinación entre áreas |
| **Marco normativo interno** | **Política** (qué y por qué, aprobada por la dirección) → **normas** (qué es obligatorio) → **procedimientos** (cómo) → **guías** (recomendaciones) |
| **Métricas e informes** | KPI/KRI para la dirección (cap. 28, 32) |
| **Cultura y concienciación** | Programa continuo (cap. 17) |

> 📌 **Separación de funciones.** En el ENS, el **Responsable de Seguridad** debe ser distinto del **Responsable del Sistema** (quien opera no se audita a sí mismo). Es una buena práctica en cualquier organización: el CISO no debería depender jerárquicamente de quien opera la infraestructura TI cuando eso cree conflictos de interés.

### Políticas esenciales

| Política | Contenido |
|---|---|
| Política de seguridad de la información | Compromiso de la dirección, objetivos, roles, marco |
| Uso aceptable | Qué pueden y no pueden hacer los usuarios (incluida la IA, cap. 23) |
| Control de accesos | JML, mínimo privilegio, MFA, revisiones (cap. 33) |
| Clasificación de la información | Niveles y tratamiento (cap. 21) |
| Gestión de incidentes | Plan y obligaciones (cap. 28) |
| Copias y continuidad | (cap. 34) |
| Gestión de vulnerabilidades y parches | SLA (cap. 32) |
| Desarrollo seguro | (cap. 22) |
| Relación con proveedores | (35.6) |
| Teletrabajo y dispositivos móviles | (caps. 15, 27) |
| Criptografía | Algoritmos, gestión de claves (cap. 4) |
| Registro y monitorización | Qué, cuánto tiempo, quién accede (cap. 25) |

---

## 35.2 Gestión de riesgos

![Proceso de gestión de riesgos](img/gestion-riesgos.svg)

**Riesgo = probabilidad × impacto** (de que una **amenaza** explote una **vulnerabilidad** de un **activo**).

| Fase | Actividades |
|---|---|
| **Contexto** | Alcance, criterios de aceptación del riesgo (**apetito** y **tolerancia** al riesgo) |
| **Identificación** | Activos (y su valor), amenazas, vulnerabilidades, controles existentes |
| **Análisis** | Probabilidad e impacto → nivel de riesgo |
| **Evaluación** | Comparar con los criterios: ¿aceptable? |
| **Tratamiento** | **Mitigar** (controles), **transferir** (seguro, contrato), **evitar** (no hacer la actividad), **aceptar** (formalmente, por el **propietario del riesgo**) |
| **Seguimiento y revisión** | Registro de riesgos vivo; revisión periódica y ante cambios |
| **Comunicación** | A la dirección y partes interesadas |

### Análisis cualitativo: la matriz de riesgos

| Probabilidad ↓ / Impacto → | Bajo | Medio | Alto | Muy alto |
|---|---|---|---|---|
| **Muy probable** | 🟡 Medio | 🟠 Alto | 🔴 Crítico | 🔴 Crítico |
| **Probable** | 🟢 Bajo | 🟡 Medio | 🟠 Alto | 🔴 Crítico |
| **Posible** | 🟢 Bajo | 🟡 Medio | 🟡 Medio | 🟠 Alto |
| **Improbable** | 🟢 Bajo | 🟢 Bajo | 🟡 Medio | 🟡 Medio |

### Registro de riesgos (ejemplo)

| ID | Riesgo | Activo | Prob. | Impacto | Nivel inherente | Tratamiento | Responsable | Nivel residual |
|---|---|---|---|---|---|---|---|---|
| R-07 | Ransomware que paraliza la producción | Planta, ERP, AD | Probable | Muy alto | 🔴 Crítico | Mitigar: EDR+MDR, copias inmutables, segmentación OT, MFA VPN | Dir. Operaciones | 🟡 Medio |
| R-12 | Fraude BEC en pagos a proveedores | Finanzas, correo | Posible | Alto | 🟡 Medio | Mitigar: verificación telefónica de cambios de IBAN; transferir: ciberseguro | Dir. Financiera | 🟢 Bajo |
| R-19 | Fuga de datos de pacientes por sobrecompartición en SharePoint | SharePoint | Posible | Muy alto | 🟠 Alto | Mitigar: revisión de permisos, etiquetas, DLP | DPO / CISO | 🟡 Medio |

### Análisis cuantitativo: FAIR

**FAIR** (*Factor Analysis of Information Risk*, Open Group) expresa el riesgo en **dinero** y como **distribución de probabilidad**: frecuencia de eventos de pérdida × magnitud de la pérdida, con rangos (mínimo, más probable, máximo) y simulaciones de Monte Carlo. Permite responder a la dirección: «Con un 90 % de confianza, la pérdida anual esperada por ransomware está entre 200.000 y 1,8 M€; esta inversión de 150.000 € la reduce a 50.000–600.000 €».

Fórmulas clásicas (más simples):

- **SLE** (*Single Loss Expectancy*) = valor del activo × factor de exposición.
- **ARO** (*Annualized Rate of Occurrence*) = veces al año.
- **ALE** (*Annualized Loss Expectancy*) = SLE × ARO.

> 💡 **Metodologías españolas.** **MAGERIT v3** (Ministerio de Hacienda y Función Pública) y la herramienta **PILAR** del CCN son la referencia en el sector público y para el **ENS**: catálogo de activos, dimensiones (D, I, C, A, T: disponibilidad, integridad, confidencialidad, autenticidad, trazabilidad), amenazas y salvaguardas. **µPILAR** es una versión simplificada.

---

## 35.3 ISO/IEC 27001:2022

**ISO/IEC 27001** especifica los requisitos de un **Sistema de Gestión de Seguridad de la Información (SGSI)**: es **certificable** por entidades acreditadas (ENAC en España). La versión **2022** sustituyó a la de 2013 (transición finalizada en octubre de 2025).

### Estructura: cláusulas 4–10 (ciclo PDCA)

| Cláusula | Contenido |
|---|---|
| 4. Contexto | Partes interesadas, **alcance** del SGSI (incluye el cambio climático como cuestión a considerar, enmienda de 2024) |
| 5. Liderazgo | Compromiso de la dirección, política, roles |
| 6. Planificación | **Evaluación y tratamiento de riesgos**, objetivos, **Declaración de Aplicabilidad (SoA)**, planificación de cambios |
| 7. Soporte | Recursos, competencia, concienciación, comunicación, **información documentada** |
| 8. Operación | Ejecutar el tratamiento de riesgos y los controles |
| 9. Evaluación del desempeño | Medición, **auditoría interna**, **revisión por la dirección** |
| 10. Mejora | No conformidades, **acciones correctivas**, mejora continua |

### Anexo A: 93 controles en 4 temas

| Tema | Nº | Ejemplos |
|---|---|---|
| **Organizativos** (5.x) | 37 | Políticas, roles, **inteligencia de amenazas (5.7, nuevo)**, inventario, control de accesos, proveedores, **seguridad de servicios en la nube (5.23, nuevo)**, gestión de incidentes, **preparación TIC para la continuidad (5.30, nuevo)** |
| **Personas** (6.x) | 8 | Selección, formación, teletrabajo, reporte de eventos |
| **Físicos** (7.x) | 14 | Perímetros, **monitorización de la seguridad física (7.4, nuevo)**, equipos, soportes |
| **Tecnológicos** (8.x) | 34 | Endpoints, privilegios, malware, vulnerabilidades, **gestión de la configuración (8.9)**, **borrado de información (8.10)**, **enmascaramiento de datos (8.11)**, **prevención de fuga de datos (8.12)**, copias, registro, **monitorización de actividades (8.16)**, **filtrado web (8.23)**, **codificación segura (8.28)** (nuevos) |

**ISO/IEC 27002:2022** es la **guía de implementación** de esos controles, con atributos (tipo de control, propiedades CIA, conceptos del CSF: identificar, proteger, detectar, responder, recuperar).

> 📌 **Declaración de Aplicabilidad (SoA):** documento que lista los 93 controles indicando **si se aplican o no**, **por qué** (justificación vinculada a los riesgos) y su estado de implantación. Es el documento central de una auditoría.

Familia relacionada: **27005** (riesgos), **27017** (cloud), **27018** (privacidad en cloud), **27701** (privacidad, extensión del SGSI), **27035** (incidentes), **27037** (evidencias), **42001** (IA).

---

## 35.4 Esquema Nacional de Seguridad (ENS)

El **ENS** (Real Decreto **311/2022**) es **obligatorio** para el **sector público** español y para las **empresas que le prestan servicios** o le suministran soluciones (por ejemplo, un proveedor cloud o de software para un ayuntamiento).

| Concepto | Descripción |
|---|---|
| **Principios básicos** | Seguridad integral, gestión de riesgos, prevención/detección/respuesta/conservación, líneas de defensa, vigilancia continua, reevaluación periódica, diferenciación de responsabilidades |
| **Categorización del sistema** | **BÁSICA, MEDIA o ALTA**, según el impacto en las **dimensiones** (C, I, D, A, T) de la información y los servicios |
| **Medidas de seguridad** (Anexo II) | **Marco organizativo** (org), **marco operacional** (op: planificación, control de acceso, explotación, recursos externos, servicios en la nube, continuidad, monitorización) y **medidas de protección** (mp: instalaciones, personal, equipos, comunicaciones, soportes, aplicaciones, información, servicios), con **refuerzos** según la categoría |
| **Perfiles de cumplimiento específicos** | Adaptaciones para entidades concretas (p. ej., entidades locales, universidades, sanidad) |
| **Conformidad** | **Autoevaluación** para categoría BÁSICA; **certificación** por entidad acreditada para MEDIA y ALTA; publicación de la conformidad |
| **Notificación de incidentes** | Al **CCN-CERT** |
| **Herramientas del CCN** | **INES** (informe del estado de la seguridad), **PILAR**, **LUCIA** (gestión de incidentes), **CLAUDIA/microCLAUDIA** (vacunas contra ransomware), **CARMEN/REYES**, guías **CCN-STIC** (serie 800 para el ENS) |

> 💡 **Relación ENS–ISO 27001:** comparten enfoque (riesgos, medidas, mejora continua) y hay tablas de correspondencia; muchas organizaciones certifican ambos. El ENS es más **prescriptivo** (indica medidas concretas por categoría) y es **obligatorio** en su ámbito.

---

## 35.5 Regulación europea

| Norma | A quién | Qué exige (resumen) |
|---|---|---|
| **NIS2** (Directiva (UE) 2022/2555) | Entidades **esenciales** e **importantes** de 18 sectores (energía, transporte, banca, sanidad, agua, infraestructura digital, gestión de servicios TIC, administración pública, espacio, postal, residuos, química, alimentación, fabricación, proveedores digitales, investigación…) — en general medianas y grandes empresas | **Gestión de riesgos** (art. 21: políticas, gestión de incidentes, continuidad y copias, **cadena de suministro**, desarrollo seguro y vulnerabilidades, evaluación de eficacia, **higiene y formación**, criptografía, RR. HH. y control de accesos, **MFA**), **notificación** (24 h/72 h/1 mes), **responsabilidad de la dirección**, supervisión y **sanciones** (hasta 10 M€ o 2 % de la facturación mundial para esenciales). En España, transposición mediante la ley de coordinación y gobernanza de la ciberseguridad |
| **DORA** (Reglamento (UE) 2022/2554) | **Sector financiero** (bancos, aseguradoras, gestoras, cripto…) y sus **proveedores TIC críticos** | Marco de gestión del riesgo TIC, gestión y **notificación de incidentes** (4 h), **pruebas de resiliencia** (incluido **TLPT** para entidades significativas), **riesgo de terceros TIC** (registro de contratos, cláusulas), intercambio de información. Aplicable desde el 17 de enero de 2025 |
| **RGPD** + **LOPDGDD** | Quien trate **datos personales** | Principios, base jurídica, derechos, **privacidad desde el diseño**, registro de actividades, **EIPD/DPIA**, **seguridad del tratamiento (art. 32)**, notificación de brechas (72 h), DPD. Sanciones hasta 20 M€ o 4 % |
| **Cyber Resilience Act (CRA)** (Reglamento (UE) 2024/2847) | Fabricantes de **productos con elementos digitales** (hardware y software) vendidos en la UE | Seguridad desde el diseño y por defecto, **gestión de vulnerabilidades** durante el ciclo de vida, **SBOM**, actualizaciones de seguridad, notificación de vulnerabilidades explotadas a ENISA (desde septiembre de 2026), marcado CE; obligaciones principales desde diciembre de 2027 |
| **AI Act** (Reglamento (UE) 2024/1689) | Proveedores y usuarios de sistemas de IA | Por niveles de riesgo (cap. 23) |
| **Ley PIC** (8/2011) | Operadores de infraestructuras críticas en España | Planes de seguridad del operador, coordinación con el CNPIC |
| **eIDAS 2** | Identidad digital y servicios de confianza | Cartera europea de identidad digital |

---

## 35.6 Otros marcos y estándares

| Marco | Ámbito | Notas |
|---|---|---|
| **NIST CSF 2.0** (2024) | Universal, voluntario | 6 funciones: **Govern**, Identify, Protect, Detect, Respond, Recover; perfiles y niveles; muy útil como **lenguaje común** (cap. 5) |
| **CIS Controls v8.1** | Universal | 18 controles priorizados con **grupos de implementación** IG1–IG3: IG1 es la «higiene básica» para cualquier pyme (cap. 1) |
| **SOC 2** (AICPA) | Proveedores de servicios (SaaS), muy pedido por clientes de EE. UU. | Informe de auditoría sobre los *Trust Services Criteria* (seguridad, disponibilidad, integridad del procesamiento, confidencialidad, privacidad). **Tipo I** (diseño en un momento) vs. **Tipo II** (eficacia durante un periodo, 6–12 meses) |
| **PCI DSS v4.0.1** | Quien almacene, procese o transmita datos de **tarjetas de pago** | 12 requisitos; desde **marzo de 2025** son obligatorios los nuevos requisitos de v4 (MFA para todo acceso al CDE, protección de scripts en páginas de pago, análisis de riesgo dirigido…) |
| **COBIT 2019** (ISACA) | Gobierno de TI | |
| **ISO 22301** | Continuidad | (cap. 34) |
| **TISAX** | Sector automoción | Basado en VDA ISA |
| **HDS**, **HIPAA** | Sanidad (Francia, EE. UU.) | |

> 💡 **Mapear una vez, cumplir muchas.** Usa un marco de controles **común** (por ejemplo, ISO 27001/27002 o NIST CSF) y **mapea** cada control a las normas que te aplican (ENS, NIS2, DORA, PCI…). Herramientas de GRC (Eramba —open source—, CISO Assistant —open source—, ServiceNow IRM, Archer, OneTrust, Vanta/Drata para SOC 2/ISO) ayudan a gestionar controles, evidencias y auditorías.

---

## 35.7 Gestión de terceros y cadena de suministro

Una parte creciente de los incidentes viene de **proveedores**: software comprometido, accesos remotos de mantenimiento, proveedores de servicios gestionados (MSP), SaaS con tus datos.

| Fase | Actividades |
|---|---|
| **Antes de contratar** | **Clasificar** al proveedor por criticidad (¿qué datos y accesos tendrá?), **diligencia debida**: cuestionarios (CAIQ de CSA, SIG), certificaciones (ISO 27001, ENS, SOC 2), informes de pentest, **ciberpuntuaciones** externas (con cautela) |
| **Contrato** | Cláusulas de seguridad: requisitos mínimos, **notificación de incidentes** (en horas), derecho a auditar, subcontratación, ubicación de datos, devolución/borrado al finalizar, SLA, **contrato de encargo de tratamiento** (RGPD art. 28), requisitos de DORA/NIS2 |
| **Durante** | Accesos **mínimos y controlados** (PAM, cap. 33), monitorización, revisiones periódicas, inventario de integraciones (apps OAuth, APIs, conexiones VPN) |
| **Salida** | Revocar accesos, recuperar datos, certificado de borrado |

## 35.8 Auditoría

| Tipo | Quién | Objetivo |
|---|---|---|
| **Primera parte** (interna) | Auditoría interna, independiente del área auditada | Verificar el SGSI y preparar la certificación |
| **Segunda parte** | Un cliente audita a su proveedor | Diligencia debida |
| **Tercera parte** | Entidad de certificación acreditada | **Certificación** (ISO 27001, ENS) |

Proceso: planificación → revisión documental → entrevistas y **pruebas de evidencias** (muestreo) → **hallazgos** (no conformidades mayores/menores, observaciones, oportunidades de mejora) → informe → **plan de acciones correctivas** → seguimiento.

> 📌 **Consejo para el defensor técnico:** las auditorías piden **evidencias**, no promesas. Si automatizas la generación de evidencias (informes periódicos de parches, revisiones de acceso, pruebas de restauración, métricas del SOC), las auditorías dejan de ser una pesadilla y se convierten en un subproducto de hacer bien el trabajo.

## 35.9 Comunicar con la dirección

| Haz | Evita |
|---|---|
| Hablar de **riesgo para el negocio** (procesos, euros, clientes, multas, reputación) | Jerga técnica (CVE, TTP, EDR) sin traducir |
| Presentar **opciones** con coste, beneficio y riesgo residual | Pedir presupuesto «porque hay muchas amenazas» |
| Usar **pocas métricas** con tendencia (KRI) | Paneles con 50 gráficos |
| Comparar con **marcos y sectores** (NIST CSF, ENS, *benchmarks*) | Generar miedo (FUD) |
| Ejercicios **tabletop** con la dirección | Que la dirección conozca el plan de crisis el día del incidente |

```text
Plantilla de informe trimestral para el comité de dirección (1 página)
1. Resumen: estado general (🟢🟡🔴) y tendencia.
2. Principales riesgos (top 5) y su evolución.
3. Incidentes relevantes del trimestre: impacto y lecciones.
4. Indicadores clave: % MFA resistente a phishing en privilegiados, vulnerabilidades KEV abiertas,
   cobertura de EDR, resultado de la última prueba de restauración, tasa de reporte de phishing.
5. Cumplimiento: NIS2 / ENS / ISO 27001 (hitos, auditorías, hallazgos abiertos).
6. Decisiones que se solicitan (con opciones y coste).
```

## 35.10 Práctica integrada

> 🧪 **Práctica 35.1 — Mini-SGSI.** Para una organización ficticia de 80 personas (o tu laboratorio como «empresa»): define el **alcance**, escribe la **política de seguridad** (1 página), haz un **análisis de riesgos** con 10 riesgos y su tratamiento, y una **Declaración de Aplicabilidad** con 20 controles del Anexo A justificados. Puedes usar **CISO Assistant** (open source) para gestionarlo.

> 🧪 **Práctica 35.2 — ENS.** Categoriza un sistema ficticio (por ejemplo, la sede electrónica de un ayuntamiento pequeño) según las dimensiones del ENS y determina las medidas aplicables con la guía **CCN-STIC 803/804**. Si tienes acceso, prueba **µPILAR** o **INES**.

> 🧪 **Práctica 35.3 — Mapa normativo.** Haz una tabla que relacione 10 medidas técnicas de este libro (MFA, EDR, copias inmutables, gestión de vulnerabilidades, registro centralizado…) con los artículos/controles de **NIST CSF 2.0, ISO 27001:2022, ENS y NIS2 (art. 21)** que cubren.

## Resumen

- **Gobierno**: estrategia, roles (dirección responsable, CISO, comités), políticas, métricas, separación de funciones.
- **Riesgos**: identificar, analizar (matriz cualitativa, **FAIR**, ALE), tratar (mitigar, transferir, evitar, aceptar), registrar y revisar; **MAGERIT/PILAR**.
- **ISO 27001:2022**: SGSI certificable, cláusulas 4–10, **93 controles** en 4 temas, **SoA**.
- **ENS**: obligatorio en el sector público y sus proveedores; categorías BÁSICA/MEDIA/ALTA; certificación.
- **NIS2, DORA, RGPD, CRA, AI Act**: gestión de riesgos, notificación, cadena de suministro, responsabilidad de la dirección.
- **NIST CSF 2.0, CIS Controls, SOC 2, PCI DSS 4.0**: mapear una vez, cumplir muchas.
- Terceros, auditoría basada en evidencias y **comunicación en clave de negocio**.

## Autoevaluación

1. ¿Cuáles son las cuatro opciones de tratamiento del riesgo?
2. ¿Qué es la Declaración de Aplicabilidad?
3. ¿Cuántos controles tiene el Anexo A de ISO 27001:2022 y en qué temas se agrupan?
4. ¿A quién obliga el ENS?
5. ¿Qué novedad clave introduce NIS2 respecto a los órganos de dirección?
6. ¿Qué diferencia hay entre un informe SOC 2 Tipo I y Tipo II?
7. Calcula el ALE si un incidente cuesta 200.000 € y se espera una vez cada 4 años.

<details>
<summary><strong>Soluciones</strong></summary>

1. Mitigar (reducir), transferir (compartir), evitar y aceptar.
2. El documento que lista todos los controles del Anexo A, indicando si se aplican, por qué (en relación con los riesgos) y su estado de implantación.
3. 93 controles en 4 temas: organizativos (37), de personas (8), físicos (14) y tecnológicos (34).
4. Al sector público español y a las entidades del sector privado que le prestan servicios o suministran soluciones.
5. Que los órganos de dirección deben aprobar las medidas de gestión de riesgos, supervisar su aplicación, recibir formación y pueden ser considerados responsables de los incumplimientos.
6. Tipo I evalúa el diseño de los controles en una fecha; Tipo II evalúa además su funcionamiento eficaz durante un periodo (normalmente 6–12 meses).
7. ALE = SLE × ARO = 200.000 € × 0,25 = **50.000 € al año**.
</details>

## Referencias

- ISO/IEC 27001:2022, 27002:2022, 27005:2022.
- Real Decreto 311/2022 (ENS); guías **CCN-STIC serie 800**; portal del ENS del CCN.
- MAGERIT v3 (PAe); PILAR (CCN).
- Directiva (UE) 2022/2555 (NIS2); Reglamento (UE) 2022/2554 (DORA); Reglamento (UE) 2016/679 (RGPD) y LO 3/2018 (LOPDGDD); Reglamento (UE) 2024/2847 (CRA).
- NIST CSF 2.0; CIS Controls v8.1; PCI DSS v4.0.1; AICPA *Trust Services Criteria*.
- The Open Group, *Open FAIR Body of Knowledge*; Douglas Hubbard, *How to Measure Anything in Cybersecurity Risk*.
- ENISA, guías de implementación de NIS2.
