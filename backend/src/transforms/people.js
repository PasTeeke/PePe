// Transforms "personnes & données" — géocodage, dispo de comptes, DOCINT,
// et outils fragiles à session (GHunt, toutatis). Tout local/gratuit.
import { spawn } from "node:child_process";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { env } from "../env.js";

const UA = "PePe-OSINT/1.0";
class ToolUnavailable extends Error {}
const egressGuard = () => { if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)"); };

function runCmd(cmd, args, { timeout = 180000 } = {}) {
  return new Promise((resolve, reject) => {
    let stdout = "", stderr = "", child;
    try { child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] }); }
    catch { return reject(new ToolUnavailable(`${cmd} indisponible`)); }
    const timer = setTimeout(() => { try { child.kill("SIGKILL"); } catch {} resolve({ stdout, stderr, code: -1, timedOut: true }); }, timeout);
    child.on("error", (e) => { clearTimeout(timer); if (e.code === "ENOENT") reject(new ToolUnavailable(`${cmd} n'est pas installé`)); else reject(e); });
    child.stdout.on("data", (d) => { stdout += d; });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => { clearTimeout(timer); resolve({ stdout, stderr, code }); });
  });
}

async function jget(url, { headers = {}, timeout = 20000 } = {}) {
  egressGuard();
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { headers: { "User-Agent": UA, Accept: "application/json", ...headers }, signal: ctrl.signal });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch {}
    return { ok: res.ok, status: res.status, json, text };
  } finally { clearTimeout(t); }
}

export function documentPeople(files) {
  const pick = (keys) => new Set(files.flatMap((f) => keys.flatMap((k) => f[k] ?? [])).map((v) => String(v).trim()).filter((v) => v.length > 1 && v.length < 60));
  return { authors: pick(["Author", "Creator", "LastModifiedBy"]), software: pick(["Producer", "Software", "Application", "Company"]) };
}

// socialscan écrit ses booléens en texte : « pris » = réponse reçue, valeur valide, plus disponible.
export const takenPlatforms = (report) => [...new Set(Object.values(report).flat()
  .filter((r) => r.success === "True" && r.valid === "True" && r.available === "False").map((r) => r.platform))];

export const PEOPLE_TRANSFORMS = [
  // ── Géocodage : adresse → coordonnées (Nominatim/OSM, gratuit) ────────────
  {
    id: "nominatim_geocode", name: "Adresse → coordonnées (Nominatim)", inputTypes: ["address"],
    async run(e) {
      const r = await jget(`https://nominatim.openstreetmap.org/search?q=${encodeURIComponent(e.value)}&format=json&limit=3&addressdetails=1`);
      const results = r.json || [];
      const entities = []; const links = [];
      for (const g of results.slice(0, 3)) {
        const geo = `${parseFloat(g.lat).toFixed(6)},${parseFloat(g.lon).toFixed(6)}`;
        entities.push({ type: "geo", value: geo, label: (g.display_name || "").slice(0, 50), props: { display: g.display_name, type: g.type, importance: g.importance } });
        links.push({ to: { type: "geo", value: geo }, relation: "géocodé" });
      }
      return { entities, links, props: { resultats: results.length } };
    },
  },
  // Coordonnées → adresse (reverse).
  {
    id: "nominatim_reverse", name: "Coordonnées → adresse (reverse)", inputTypes: ["geo"],
    async run(e) {
      const [lat, lon] = String(e.value).split(",").map((x) => parseFloat(x.trim()));
      if (!isFinite(lat) || !isFinite(lon)) return { skipped: "format attendu : lat,lon" };
      const r = await jget(`https://nominatim.openstreetmap.org/reverse?lat=${lat}&lon=${lon}&format=json&addressdetails=1`);
      const d = r.json || {};
      const entities = []; const links = [];
      if (d.display_name) { entities.push({ type: "address", value: d.display_name }); links.push({ to: { type: "address", value: d.display_name }, relation: "adresse" }); }
      return { entities, links, props: { pays: d.address?.country, ville: d.address?.city || d.address?.town, code_postal: d.address?.postcode } };
    },
  },

  // ── socialscan : dispo/pris d'un e-mail ou pseudo sur des plateformes ─────
  {
    id: "socialscan", name: "Disponibilité e-mail/pseudo (socialscan)", inputTypes: ["email", "username"], tool: "socialscan",
    async run(e) {
      egressGuard();
      const dir = await mkdtemp(join(tmpdir(), "socialscan-"));
      let uniq = [];
      try {
        await runCmd("socialscan", [e.value, "--json", join(dir, "out.json")], { timeout: 120000 });
        uniq = takenPlatforms(JSON.parse(await readFile(join(dir, "out.json"), "utf8")));
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
      const entities = uniq.map((p) => ({ type: "account", value: `${p}:${e.value}`, label: `${p} (pris)` }));
      return { entities, links: entities.map((x) => ({ to: { type: "account", value: x.value }, relation: "compte existant" })), props: { plateformes_prises: uniq.length } };
    },
  },

  // ── Blackbird : pseudo → comptes (complète Maigret/Sherlock) ──────────────
  {
    id: "blackbird", name: "Comptes par pseudo (Blackbird)", inputTypes: ["username", "person"], tool: "blackbird",
    async run(e) {
      egressGuard();
      const { stdout } = await runCmd("blackbird", ["-u", e.value, "--no-update"], { timeout: 240000 });
      const urls = [...new Set((stdout.match(/https?:\/\/[^\s\]]+/g) || []).map((u) => u.trim()))].slice(0, 150);
      const entities = urls.map((u) => ({ type: "url", value: u, label: (() => { try { return new URL(u).hostname; } catch { return u; } })() }));
      return { entities, links: entities.map((x) => ({ to: { type: "url", value: x.value }, relation: "compte" })), props: { comptes: entities.length } };
    },
  },

  // ── DOCINT : documents publics d'un domaine → auteurs (PyMeta) — FRAGILE ──
  {
    id: "pymeta", name: "Documents & auteurs (PyMeta) — fragile", inputTypes: ["domain"], tool: "pymeta",
    async run(e) {
      egressGuard();
      // PyMeta place le domaine dans une commande shell.
      if (!/^[a-z0-9.-]+$/i.test(e.value) || e.value.startsWith("-")) throw new Error("Nom de domaine invalide");
      const dir = await mkdtemp(join(tmpdir(), "pymeta-"));
      try {
        await runCmd("pymeta", ["-d", e.value, "-o", dir, "-f", join(dir, "rapport.csv")], { timeout: 300000 });
        const { stdout } = await runCmd("exiftool", ["-j", "-r", dir], { timeout: 60000 });
        const { authors, software } = documentPeople(JSON.parse(stdout || "[]"));
        const entities = []; const links = [];
        for (const nm of [...authors].slice(0, 40)) if (nm && !/^n\/?a$/i.test(nm)) { entities.push({ type: "person", value: nm, label: nm }); links.push({ to: { type: "person", value: nm }, relation: "auteur de document" }); }
        return { entities, links, props: { auteurs: entities.length, logiciels: [...software].slice(0, 10) } };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    },
  },

  // ── GHunt : e-mail → compte Google public — FRAGILE (session requise) ─────
  {
    id: "ghunt_email", name: "Compte Google (GHunt) — session requise", inputTypes: ["email"], tool: "ghunt",
    async run(e) {
      egressGuard();
      const dir = await mkdtemp(join(tmpdir(), "ghunt-"));
      const out = join(dir, "g.json");
      try {
        const { stdout, stderr } = await runCmd("ghunt", ["email", "--json", out, e.value], { timeout: 120000 });
        let d = {}; try { d = JSON.parse(await readFile(out, "utf8")); } catch { d = {}; }
        if (!d || (!d.PROFILE_CONTAINER && !d.profile && !Object.keys(d).length)) {
          if (/login|creds|authenticat/i.test(stdout + stderr)) return { skipped: "GHunt nécessite une session : lancez `docker exec -it pepe ghunt login`" };
          return { skipped: "aucune donnée Google (compte inexistant ou privé)" };
        }
        const prof = d.PROFILE_CONTAINER?.profile || d.profile || {};
        const entities = []; const links = [];
        const name = prof.names?.[0]?.fullname || prof.name;
        if (name) { entities.push({ type: "person", value: name, label: name }); links.push({ to: { type: "person", value: name }, relation: "identité Google" }); }
        return { entities, links, props: { gaiaID: prof.personId || prof.gaiaID, nom: name, photo: prof.profilePhotos?.[0]?.url } };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    },
  },

  // ── toutatis : pseudo Instagram → infos publiques — FRAGILE (sessionid) ───
  {
    id: "toutatis", name: "Infos Instagram (toutatis) — sessionid requis", inputTypes: ["username"], tool: "toutatis",
    async run(e, keys) {
      egressGuard();
      const sid = keys?.igSession;
      if (!sid) return { skipped: "sessionid Instagram requis (Réglages > clés)" };
      const { stdout } = await runCmd("toutatis", ["-u", e.value, "-s", sid], { timeout: 90000 });
      const grab = (re) => { const m = stdout.match(re); return m ? m[1].trim() : null; };
      const entities = []; const links = [];
      const email = grab(/email\s*:?\s*([^\s]+@[^\s]+)/i);
      if (email) { entities.push({ type: "email", value: email }); links.push({ to: { type: "email", value: email }, relation: "e-mail (obfusqué)" }); }
      return { entities, links, props: {
        userID: grab(/id\s*:?\s*(\d{3,})/i), telephone_obfusque: grab(/phone\s*:?\s*([^\s]+)/i),
        email_obfusque: email, public: /is public|public account/i.test(stdout) },
      };
    },
  },
];
