# 🛡️ Ciberseguridad defensiva: de cero a experto

Libro profesional en español para trabajar en **ciberseguridad defensiva (Blue Team)**, desde los fundamentos hasta nivel de certificación, con una **web complementaria** más visual: vídeos animados narrados, simuladores interactivos y tarjetas de repaso.

🌐 **Web:** https://melvinfranco99.github.io/ciberseguridad-defensiva-de-cero-a-experto/ · 📕 [Descargar PDF](https://melvinfranco99.github.io/ciberseguridad-defensiva-de-cero-a-experto/descargas/ciberseguridad-defensiva.pdf)

| | |
|---|---|
| 📘 **Libro** | 38 capítulos + 5 apéndices · ~132 000 palabras · 41 ilustraciones · 38 capturas · 56 diagramas |
| 🎬 **Vídeos** | 13 vídeos animados con voz y subtítulos (~29 min), contados desde otra perspectiva |
| 🧪 **Interactivos** | 9 simuladores y utilidades que funcionan en el navegador |
| 🧠 **Práctica** | 236 preguntas de autoevaluación como tarjetas de repaso |
| 📄 **PDF** | `docs/descargas/ciberseguridad-defensiva.pdf` (A4, 674 páginas) |

**Temas:** sistemas, redes, telecomunicaciones (móvil, VoIP, BGP, OT), Linux, Windows, Active Directory, cloud (AWS, Azure/Entra ID, Microsoft 365 y SharePoint, GCP, Kubernetes), inteligencia artificial (seguridad de LLM y uso de Claude/GPT en el SOC), SIEM, ingeniería de detección, EDR, respuesta a incidentes, forense, threat hunting, malware, vulnerabilidades, identidad y Zero Trust, copias y ransomware, GRC (ISO 27001, ENS, NIS2, DORA) y carrera profesional.

## Estructura

```
libro/                 Capítulos en Markdown (fuente del libro), img/ (SVG) y capturas/
docs/                  Web estática (GitHub Pages): index, libro/, videos, interactivos, practica
herramientas/          Scripts de construcción, guiones de vídeo, reglas Sigma/YARA y plantillas
```

## Leer

- **En la web:** abre `docs/index.html` (funciona también sin servidor, con doble clic) o publica con GitHub Pages.
- **En GitHub:** empieza por [`libro/00-prologo.md`](libro/00-prologo.md).
- **En PDF:** [`docs/descargas/ciberseguridad-defensiva.pdf`](docs/descargas/ciberseguridad-defensiva.pdf).

Todas las páginas web tienen un botón para cambiar entre **modo claro y oscuro**.

## Publicar con GitHub Pages

*Settings → Pages → Build and deployment → Deploy from a branch → `main` / `/docs`.*

## Reconstruir

Requisitos: Node.js, Google Chrome/Chromium, ffmpeg y Python 3 con `edge-tts` y `pyyaml`.

```bash
npm install
node herramientas/construir-libro.mjs --pdf     # libro web + datos + PDF
node herramientas/validar-mermaid.mjs           # valida los diagramas
python3 herramientas/generar-videos.py          # narración y tiempos de los vídeos (requiere Internet)
node herramientas/capturas-terminal.mjs         # capturas de terminal (SVG)
node herramientas/capturas-gui.mjs              # recreaciones de interfaces (PNG)
```

Los guiones de los vídeos están en `herramientas/videos/*.yaml`: cada paso une una frase de narración con el elemento que aparece en pantalla.

## Notas

- Las direcciones IP de los ejemplos pertenecen a los rangos de documentación (RFC 5737) y los nombres (`empresa.local`, agarcia, INC-0412…) son ficticios.
- Las capturas de interfaces gráficas son **recreaciones ilustrativas** de laboratorio.
- La narración de los vídeos es sintética (voces neuronales de Microsoft Edge).
- Practica solo en tu laboratorio o con autorización por escrito.
