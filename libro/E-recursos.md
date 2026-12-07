# Apéndice E. Recursos y bibliografía

## E.1 Libros recomendados

| Tema | Libro |
|---|---|
| Fundamentos | *Cybersecurity Essentials* (Brooks, Grow, Craig, Short); *Computer Security: Principles and Practice* (Stallings, Brown) |
| Redes | *TCP/IP Illustrated, Vol. 1* (Fall, Stevens); *Practical Packet Analysis* (Chris Sanders) |
| Monitorización | *The Practice of Network Security Monitoring* (Richard Bejtlich); *Applied Network Security Monitoring* (Sanders, Smith) |
| Linux | *How Linux Works* (Brian Ward); *Linux Basics for Hackers* (OccupyTheWeb) |
| Windows | *Windows Internals* (Yosifovich, Ionescu, Russinovich, Solomon); *Windows Security Internals* (James Forshaw) |
| Active Directory | *Active Directory* (O'Reilly, Desmond et al.); blog *adsecurity.org* (Sean Metcalf) |
| SOC y detección | *Blue Team Handbook: SOC, SIEM, and Threat Hunting* (Don Murdoch); *Practical Threat Detection Engineering* (Megan Roddie et al.); *Crafting the InfoSec Playbook* (Bollinger, Enright, Valites) |
| Respuesta y forense | *Incident Response & Computer Forensics* (Luttgens, Pepe, Mandia); *The Art of Memory Forensics* (Ligh, Case, Levy, Walters); *Investigating Windows Systems* (Harlan Carvey) |
| Hunting e inteligencia | *Intelligence-Driven Incident Response* (Roberts, Brown); *Practical Threat Intelligence and Data-Driven Threat Hunting* (Valentina Costa-Gazcón) |
| Malware | *Practical Malware Analysis* (Sikorski, Honig); *Learning Malware Analysis* (Monnappa K A); *Evasive Malware* (Kyle Cucci) |
| Cloud | *AWS Security* (Dylan Shields); *Hacking the Cloud* (web, Nick Frichette); *Container Security* (Liz Rice); *Microsoft Azure Security Infrastructure* |
| Arquitectura y Zero Trust | *Zero Trust Networks* (Gilman, Barth); *Security Engineering* (Ross Anderson, gratuito en línea) |
| IA | *Adversarial AI Attacks, Mitigations, and Defense Strategies* (John Sotiropoulos); OWASP *Top 10 for LLM Applications* |
| Gestión y riesgo | *How to Measure Anything in Cybersecurity Risk* (Hubbard, Seiersen); *The Cyber Risk Handbook*; *CISO Desk Reference Guide* |
| Ingeniería social | *Social Engineering: The Science of Human Hacking* (Christopher Hadnagy) |
| Divulgación | *Sandworm* y *Tracers in the Dark* (Andy Greenberg); *Countdown to Zero Day* (Kim Zetter); *This Is How They Tell Me the World Ends* (Nicole Perlroth) |

## E.2 Marcos y estándares (gratuitos)

- **MITRE**: ATT&CK, D3FEND, ATLAS (IA), CAR, Engage — <https://attack.mitre.org/>, <https://d3fend.mitre.org/>, <https://atlas.mitre.org/>
- **NIST**: CSF 2.0, SP 800-53, 800-61r3, 800-63-4, 800-86, 800-92, 800-207, AI RMF — <https://csrc.nist.gov/>
- **CIS**: Controls v8.1 y Benchmarks — <https://www.cisecurity.org/>
- **OWASP**: Top 10, ASVS, Top 10 LLM, Top 10 NHI, Cheat Sheets — <https://owasp.org/>
- **CCN-CERT**: guías CCN-STIC, ENS, herramientas — <https://www.ccn-cert.cni.es/>
- **INCIBE**: guías para empresas, avisos, formación — <https://www.incibe.es/>
- **ENISA**: Threat Landscape, guías NIS2, ECSF — <https://www.enisa.europa.eu/>
- **CISA**: KEV, #StopRansomware, Zero Trust Maturity Model, CTEP — <https://www.cisa.gov/>

## E.3 Laboratorios y práctica

| Plataforma | Enfoque |
|---|---|
| **TryHackMe** | Rutas guiadas: SOC Level 1/2, Cyber Defense |
| **Hack The Box** (Sherlocks, Academy) | Retos defensivos y de forense |
| **LetsDefend** | Simulador de SOC con alertas |
| **Blue Team Labs Online** | Investigaciones y retos |
| **CyberDefenders** | Retos de DFIR, red y SIEM |
| **KC7** | Juego gratuito de investigación con KQL |
| **Splunk Boss of the SOC** | Conjuntos de datos y retos |
| **Detection Lab / GOAD / Ludus** | Laboratorios de AD automatizados |
| **flAWS / flAWS2 / CloudGoat / AzureGoat** | Laboratorios cloud vulnerables |
| **Atomic Red Team / Caldera / Stratus Red Team** | Emulación de ataques para validar detecciones |
| **Malware Traffic Analysis** | Capturas de tráfico reales con ejercicios |
| **Ciber.ES / Atenea (CCN-CERT)** | Retos en español |

## E.4 Herramientas citadas en el libro (open source o gratuitas)

| Categoría | Herramientas |
|---|---|
| SIEM / XDR | Wazuh, Elastic Security, Security Onion, Graylog, OpenSearch |
| Red | Wireshark, tcpdump, Zeek, Suricata, Arkime, RITA, nmap |
| Endpoint | Sysmon, osquery, Velociraptor, Sigma, Hayabusa, Chainsaw |
| Bastionado y auditoría | Lynis, CIS-CAT Lite, HardeningKitty, PingCastle, Purple Knight, BloodHound CE |
| Forense | Volatility 3, KAPE, herramientas de Eric Zimmerman, Plaso, Autopsy, FTK Imager, WinPmem, AVML, LiME |
| Malware | capa, FLOSS, YARA, CyberChef, oletools, pestudio, Ghidra, x64dbg, REMnux, FLARE-VM, CAPE |
| CTI | MISP, OpenCTI, ATT&CK Navigator |
| SOAR | Shuffle, n8n, TheHive + Cortex |
| Cloud | Prowler, ScoutSuite, Steampipe, Trivy, Checkov, kube-bench, Falco |
| Identidad | Keycloak, Authentik, HashiCorp Vault / OpenBao |
| GRC | CISO Assistant, Eramba |
| IA | garak, PyRIT, promptfoo |

## E.5 Comunidad en español

- **Congresos**: RootedCON (Madrid), Navaja Negra (Albacete), h-c0n, EuskalHack, Jornadas STIC CCN-CERT, ENISE (León), Cybercamp, Mundo Hacker Day, BSides (varias ciudades), Hackron, Sh3llCON, X1RedMasSegura.
- **Medios y blogs**: Una al Día (Hispasec), Segu-Info, Security Art Work (S2 Grupo), Flu Project, Un informático en el lado del mal, CCN-CERT y blog de INCIBE.
- **Podcasts**: Tierra de Hackers, Ciberseguridad sin censura, Palabra de Hacker.

## E.6 Plantillas incluidas en el repositorio

En el directorio `herramientas/` y en la web complementaria encontrarás:

- Plantilla de **informe de incidente**.
- Plantilla de **playbook** de respuesta.
- Plantilla de **registro de riesgos**.
- Plantilla de **informe para la dirección**.
- Reglas **Sigma** y **YARA** de ejemplo usadas en el libro.

> 📌 **Una última recomendación.** Los recursos cambian; los fundamentos no. Si dominas cómo funcionan los sistemas, las redes y la identidad, cualquier herramienta nueva será solo una forma distinta de mirar lo mismo.
