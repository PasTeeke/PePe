// Outils OSINT "à la carte" (indépendants du graphe).
import exifr from "exifr";
import sharp from "sharp";
import jsQR from "jsqr";
import SunCalc from "suncalc";

// data URL / base64 -> Buffer
function toBuffer(dataUrl) {
  const b64 = String(dataUrl || "").replace(/^data:[^;]+;base64,/, "");
  if (!b64) throw new Error("Image manquante");
  return Buffer.from(b64, "base64");
}

const DORK_TEMPLATES = [
  ["Documents exposés", 'site:{t} (ext:pdf | ext:xlsx | ext:docx | ext:csv)'],
  ["Répertoires ouverts", 'site:{t} intitle:"index of"'],
  ["Fichiers de config/sauvegarde", 'site:{t} (ext:env | ext:sql | ext:bak | ext:log | ext:conf)'],
  ["Pages de connexion", 'site:{t} (inurl:login | inurl:admin | inurl:signin)'],
  ["Sous-domaines (via Google)", 'site:*.{t} -www'],
  ["Fuites de code (GitHub)", '"{t}" (site:github.com | site:gitlab.com)'],
  ["Documents partagés", '"{t}" (site:docs.google.com | site:trello.com | site:pastebin.com)'],
  ["Adresses e-mail", '"@{t}" (ext:pdf | ext:xlsx | ext:csv)'],
  ["Employés (LinkedIn)", 'site:linkedin.com/in "{t}"'],
  ["Buckets cloud", '"{t}" (site:s3.amazonaws.com | site:storage.googleapis.com | site:blob.core.windows.net)'],
];

function emailPermutations(first, last, domain) {
  first = String(first || "").toLowerCase().trim(); last = String(last || "").toLowerCase().trim(); domain = String(domain || "").toLowerCase().trim();
  if (!first || !domain) throw new Error("Prénom et domaine requis");
  const f = first[0], l = last ? last[0] : "";
  const locals = new Set([first, `${first}.${last}`, `${first}${last}`, `${f}${last}`, `${f}.${last}`, `${first}_${last}`, `${first}-${last}`, `${last}.${first}`, `${last}${first}`, `${first}${l}`, `${f}${l}`]);
  return [...locals].filter(Boolean).map((x) => `${x}@${domain}`);
}

// Extraction d'IOC / sélecteurs depuis un texte collé.
function extractSelectors(text) {
  const t = String(text || "");
  const uniq = (arr) => [...new Set(arr)];
  const grab = (re) => uniq((t.match(re) || []).map((x) => x.trim()));
  return {
    emails: grab(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi),
    urls: grab(/https?:\/\/[^\s"'<>()]+/gi),
    ipv4: grab(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g),
    domains: grab(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi),
    md5: grab(/\b[a-f0-9]{32}\b/gi),
    sha256: grab(/\b[a-f0-9]{64}\b/gi),
    cves: grab(/\bCVE-\d{4}-\d{4,7}\b/gi),
    btc: grab(/\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b/g),
  };
}

export async function runTool(tool, body, _keys) {
  switch (tool) {
    case "exif": {
      const buf = toBuffer(body.image);
      const meta = await sharp(buf).metadata().catch(() => ({}));
      let exif = null;
      try { exif = await exifr.parse(buf, { gps: true, tiff: true, ifd0: true, exif: true }); } catch { exif = null; }
      const gps = exif && exif.latitude && exif.longitude ? { lat: exif.latitude, lon: exif.longitude } : null;
      return {
        dimensions: meta.width ? `${meta.width}×${meta.height}` : null, format: meta.format || null,
        camera: exif ? [exif.Make, exif.Model].filter(Boolean).join(" ") || null : null,
        software: exif?.Software || null, dateTaken: exif?.DateTimeOriginal || exif?.CreateDate || null,
        gps, gpsLink: gps ? `https://www.openstreetmap.org/?mlat=${gps.lat}&mlon=${gps.lon}#map=15/${gps.lat}/${gps.lon}` : null,
        raw: exif || {},
      };
    }
    case "qr": {
      const buf = toBuffer(body.image);
      const { data, info } = await sharp(buf).ensureAlpha().raw().toBuffer({ resolveWithObject: true });
      const code = jsQR(new Uint8ClampedArray(data), info.width, info.height);
      if (!code) throw new Error("Aucun QR code détecté");
      return { text: code.data };
    }
    case "dorks": {
      const t = String(body.target || "").trim();
      if (!t) throw new Error("Cible requise (domaine ou nom)");
      const eng = (q) => `https://www.google.com/search?q=${encodeURIComponent(q)}`;
      return { target: t, dorks: DORK_TEMPLATES.map(([label, tpl]) => { const q = tpl.replaceAll("{t}", t); return { label, query: q, url: eng(q) }; }) };
    }
    case "email-permutations":
      return { emails: emailPermutations(body.first, body.last, body.domain) };
    case "extract":
      return extractSelectors(body.text);
    case "exiftool": {
      // Métadonnées de n'importe quel fichier (PDF, docx, vidéo…) via exiftool.
      const buf = toBuffer(body.file || body.image);
      const { spawn } = await import("node:child_process");
      const { mkdtemp, writeFile, rm } = await import("node:fs/promises");
      const { tmpdir } = await import("node:os");
      const { join } = await import("node:path");
      const dir = await mkdtemp(join(tmpdir(), "exif-"));
      const fp = join(dir, "f" + (body.ext ? "." + String(body.ext).replace(/[^a-z0-9]/gi, "") : ""));
      try {
        await writeFile(fp, buf);
        const out = await new Promise((resolve) => {
          let so = "", se = "";
          let child;
          try { child = spawn("exiftool", ["-json", "-G", fp]); } catch { return resolve(null); }
          const t = setTimeout(() => { try { child.kill("SIGKILL"); } catch {} resolve(null); }, 30000);
          child.on("error", () => { clearTimeout(t); resolve(null); });
          child.stdout.on("data", (d) => (so += d));
          child.stderr.on("data", (d) => (se += d));
          child.on("close", () => { clearTimeout(t); resolve(so); });
        });
        if (!out) throw new Error("exiftool indisponible dans l'image");
        let arr = []; try { arr = JSON.parse(out); } catch {}
        const meta = arr[0] || {};
        // Filtre les champs les plus utiles en OSINT.
        const keep = {};
        for (const [k, v] of Object.entries(meta)) if (/Author|Creator|Producer|Software|Company|GPS|Make|Model|CreateDate|ModifyDate|Title|Comment|Artist|Copyright|DocumentID|Application/i.test(k)) keep[k] = v;
        return { fields: keep, all: meta };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    }
    case "suncalc": {
      const lat = parseFloat(body.lat), lon = parseFloat(body.lon);
      if (!isFinite(lat) || !isFinite(lon)) throw new Error("lat et lon requis");
      const date = body.date ? new Date(body.date) : new Date();
      const times = SunCalc.getTimes(date, lat, lon);
      const pos = SunCalc.getPosition(date, lat, lon);
      const fmt = (d) => (d instanceof Date && !isNaN(d) ? d.toISOString() : null);
      return {
        date: date.toISOString(),
        lever: fmt(times.sunrise), coucher: fmt(times.sunset),
        midi_solaire: fmt(times.solarNoon), aube: fmt(times.dawn), crepuscule: fmt(times.dusk),
        azimut_deg: (pos.azimuth * 180 / Math.PI + 180).toFixed(1),
        hauteur_deg: (pos.altitude * 180 / Math.PI).toFixed(1),
      };
    }
    default:
      throw new Error(`Outil inconnu : ${tool}`);
  }
}
