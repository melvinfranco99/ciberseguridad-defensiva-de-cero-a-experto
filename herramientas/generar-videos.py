#!/usr/bin/env python3
"""Genera la narración de los vídeos de la web.

Lee herramientas/videos/*.yaml (guiones) y produce:
  docs/assets/audio/<id>.mp3     → pista de voz completa de cada vídeo
  docs/assets/datos/videos.js    → escenas con los tiempos exactos de cada paso y subtítulos

Cada paso del guion se sintetiza por separado con edge-tts, de modo que el instante en que
aparece cada elemento animado coincide exactamente con el comienzo de su frase.

Requisitos: pip install edge-tts pyyaml · ffmpeg en el PATH
Uso: python3 herramientas/generar-videos.py [id-de-video ...]
"""
import asyncio, hashlib, json, re, subprocess, sys, wave
from pathlib import Path

import edge_tts
import yaml

RAIZ = Path(__file__).resolve().parent.parent
GUIONES = RAIZ / "herramientas" / "videos"
CACHE = GUIONES / ".cache"
AUDIO = RAIZ / "docs" / "assets" / "audio"
DATOS = RAIZ / "docs" / "assets" / "datos" / "videos.js"
SR = 24000
PAUSA_PASO, PAUSA_ESCENA, PAUSA_INICIO, PAUSA_FIN = 0.30, 0.80, 0.60, 1.5
VELOCIDAD = "+4%"
for d in (CACHE, AUDIO, DATOS.parent):
    d.mkdir(parents=True, exist_ok=True)


async def sintetizar(texto, voz, sem):
    """Devuelve (muestras PCM, lista de palabras con tiempos). Usa caché por hash."""
    h = hashlib.sha1(f"{voz}|{VELOCIDAD}|{texto}".encode()).hexdigest()[:16]
    mp3, js = CACHE / f"{h}.mp3", CACHE / f"{h}.json"
    if not (mp3.exists() and js.exists()):
        async with sem:
            for intento in range(4):
                try:
                    com = edge_tts.Communicate(texto, voz, rate=VELOCIDAD, boundary="WordBoundary")
                    datos, palabras = bytearray(), []
                    async for t in com.stream():
                        if t["type"] == "audio":
                            datos += t["data"]
                        elif t["type"] == "WordBoundary":
                            palabras.append([t["offset"] / 1e7, (t["offset"] + t["duration"]) / 1e7, t["text"]])
                    mp3.write_bytes(datos)
                    js.write_text(json.dumps(palabras, ensure_ascii=False))
                    break
                except Exception as e:  # reintenta ante cortes de red
                    print("  reintento", intento + 1, e)
                    await asyncio.sleep(2 + intento * 3)
            else:
                raise RuntimeError(f"No se pudo sintetizar: {texto[:60]}")
    pcm = subprocess.run(["ffmpeg", "-v", "error", "-i", str(mp3), "-f", "s16le", "-ac", "1", "-ar", str(SR), "-"],
                         capture_output=True, check=True).stdout
    return pcm, json.loads(js.read_text())


def silencio(seg):
    return b"\x00\x00" * int(SR * seg)


def trocear(texto, max_pal=13):
    """Divide una frase en subtítulos de longitud equilibrada, cortando en la puntuación."""
    trozos = []
    for frase in re.split(r"(?<=[.!?;])\s+", texto.strip()):
        palabras = frase.split()
        n = -(-len(palabras) // max_pal)  # nº de trozos necesarios
        objetivo = -(-len(palabras) // max(n, 1))
        while palabras:
            if len(palabras) <= max_pal:
                trozos.append(" ".join(palabras))
                break
            corte = objetivo
            # prefiere cortar tras una coma o dos puntos cercanos al objetivo
            for d in range(0, 4):
                for i in (objetivo + d, objetivo - d):
                    if 3 <= i < len(palabras) - 2 and re.search(r"[,:]$", palabras[i - 1]):
                        corte = i
                        break
                else:
                    continue
                break
            trozos.append(" ".join(palabras[:corte]))
            palabras = palabras[corte:]
    # une restos muy cortos que continúan la frase anterior («puerta.», «tú mismo.»)
    unidos = []
    for t in trozos:
        if unidos and len(t.split()) < 3 and not re.match(r"[¿¡A-ZÁÉÍÓÚÑ0-9]", t):
            unidos[-1] += " " + t
        else:
            unidos.append(t)
    return unidos


def subtitulos(texto, ini, dur, palabras):
    trozos = trocear(texto)
    fichas = [re.findall(r"\w+", t) for t in trozos]
    total = sum(len(f) for f in fichas)
    subs = []
    if palabras and total == len(palabras):  # alineación exacta con los tiempos de cada palabra
        k = 0
        for t, f in zip(trozos, fichas):
            if not f:
                continue
            a, b = palabras[k][0], palabras[k + len(f) - 1][1]
            subs.append({"ini": round(ini + a, 2), "fin": round(ini + b + 0.25, 2), "texto": t})
            k += len(f)
    else:  # reparto proporcional a la longitud del texto
        n = sum(len(t) for t in trozos) or 1
        acc = 0
        for t in trozos:
            a = acc / n * dur
            acc += len(t)
            subs.append({"ini": round(ini + a, 2), "fin": round(ini + acc / n * dur, 2), "texto": t})
    for a, b in zip(subs, subs[1:]):
        a["fin"] = min(a["fin"], b["ini"])
    return subs


async def generar(ruta, sem):
    g = yaml.safe_load(ruta.read_text(encoding="utf-8"))
    voz = g.get("voz", "es-ES-ElviraNeural")
    pasos = [p for e in g["escenas"] for p in e["pasos"]]
    resultados = await asyncio.gather(*(sintetizar(p["voz"], voz, sem) for p in pasos))
    pcm, t, k, subs = bytearray(silencio(PAUSA_INICIO)), PAUSA_INICIO, 0, []
    escenas = []
    for ie, e in enumerate(g["escenas"]):
        if ie:
            pcm += silencio(PAUSA_ESCENA)
            t += PAUSA_ESCENA
        esc = {k2: v for k2, v in e.items() if k2 != "pasos"}
        esc["ini"] = round(t - (PAUSA_ESCENA / 2 if ie else PAUSA_INICIO), 2)
        esc["pasos"] = []
        for ip, p in enumerate(e["pasos"]):
            if ip:
                pcm += silencio(PAUSA_PASO)
                t += PAUSA_PASO
            datos, palabras = resultados[k]
            k += 1
            dur = len(datos) / 2 / SR
            paso = {k2: v for k2, v in p.items() if k2 != "voz"}
            paso["t"] = round(t, 2)
            paso["voz"] = p["voz"]
            esc["pasos"].append(paso)
            subs += subtitulos(p["voz"], t, dur, palabras)
            pcm += datos
            t += dur
        escenas.append(esc)
    for a, b in zip(subs, subs[1:]):
        a["fin"] = min(a["fin"], b["ini"])
    pcm += silencio(PAUSA_FIN)
    t += PAUSA_FIN
    for i in range(len(escenas)):
        escenas[i]["fin"] = escenas[i + 1]["ini"] if i + 1 < len(escenas) else round(t, 2)
    wav = CACHE / f"{g['id']}.wav"
    with wave.open(str(wav), "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(SR); w.writeframes(bytes(pcm))
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(wav), "-c:a", "libmp3lame", "-b:a", "64k",
                    "-metadata", f"title={g['titulo']}", "-metadata", "artist=Ciberseguridad defensiva",
                    str(AUDIO / f"{g['id']}.mp3")], check=True)
    wav.unlink()
    print(f"✓ {g['id']}: {len(escenas)} escenas, {t / 60:.1f} min")
    return {
        "id": g["id"], "titulo": g["titulo"], "descripcion": g.get("descripcion", ""),
        "capitulos": g.get("capitulos", []), "nivel": g.get("nivel", ""), "voz": voz,
        "audio": f"assets/audio/{g['id']}.mp3", "duracion": round(t, 2),
        "escenas": escenas, "subtitulos": subs,
    }


async def main():
    sem = asyncio.Semaphore(4)
    solo = set(sys.argv[1:])
    previos = {}
    if solo and DATOS.exists():
        previos = {v["id"]: v for v in json.loads(DATOS.read_text(encoding="utf-8").split("=", 1)[1].rstrip(";\n "))}
    salida = []
    for ruta in sorted(GUIONES.glob("*.yaml")):
        vid_id = yaml.safe_load(ruta.read_text(encoding="utf-8"))["id"]
        if solo and vid_id not in solo and vid_id in previos:
            salida.append(previos[vid_id])
            continue
        salida.append(await generar(ruta, sem))
    DATOS.write_text("window.VIDEOS = " + json.dumps(salida, ensure_ascii=False) + ";\n", encoding="utf-8")
    print(f"{len(salida)} vídeos · {sum(v['duracion'] for v in salida) / 60:.1f} minutos en total")


asyncio.run(main())
