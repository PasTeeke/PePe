// Intégration OSINT4All : miroir des liens de la collection, rendu au style PePe.
// Source fiable = le miroir GitHub officiel (README markdown), pas la page start.me
// (qui est en JavaScript). PePe rafraîchit ~1×/mois et signale les changements.
import crypto from "node:crypto";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { getSetting, setSetting } from "../settings.js";

const RAW_URL = "https://raw.githubusercontent.com/osint4all/osint4all.github.io/main/README.md";
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");

// Parse le markdown OSINT4All en catégories → liens.
export function parseOsint4all(md) {
  const cats = [];
  let cur = null;
  for (const line of String(md).split("\n")) {
    const h = line.match(/^#{1,4}\s+(.+?)\s*$/);
    if (h) { cur = { category: h[1].trim(), links: [] }; cats.push(cur); continue; }
    if (!cur) continue;
    // liens markdown [titre](url) éventuellement suivis d'une description
    const re = /\[([^\]]+)\]\((https?:\/\/[^)]+)\)(.*)$/g;
    let m;
    while ((m = re.exec(line)) !== null) {
      const title = m[1].trim();
      const url = m[2].trim();
      const desc = (m[3] || "").replace(/^[\s—:–-]+/, "").trim();
      cur.links.push({ title, url, desc: desc.slice(0, 160) || null });
    }
  }
  return cats.filter((c) => c.links.length);
}

async function fetchMd() {
  if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 30000);
  try {
    const r = await fetch(RAW_URL, { headers: { "User-Agent": "PePe-OSINT/1.0" }, signal: ctrl.signal });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return await r.text();
  } finally { clearTimeout(t); }
}

// Rafraîchit le miroir depuis GitHub. Retourne { changed, categories, links }.
export async function refreshOsint4all() {
  const md = await fetchMd();
  const hash = sha(md);
  const prevHash = await getSetting("osint4all_hash", null);
  const cats = parseOsint4all(md);
  const nbLinks = cats.reduce((a, c) => a + c.links.length, 0);
  const changed = prevHash && prevHash !== hash;
  await setSetting("osint4all_data", JSON.stringify(cats));
  await setSetting("osint4all_hash", hash);
  await setSetting("osint4all_meta", JSON.stringify({ categories: cats.length, links: nbLinks, refreshedAt: new Date().toISOString(), changed: !!changed }));
  return { changed: !!changed, categories: cats.length, links: nbLinks };
}

// Données actuelles (depuis la base) + méta. Repli sur le seed embarqué au premier accès.
export async function getOsint4all() {
  let raw = await getSetting("osint4all_data", null);
  let meta = await getSetting("osint4all_meta", null);
  if (!raw) {
    // Premier accès : on charge le jeu de données embarqué (miroir GitHub figé au build).
    try {
      const { readFile } = await import("node:fs/promises");
      const { fileURLToPath } = await import("node:url");
      const { dirname, join } = await import("node:path");
      const seed = JSON.parse(await readFile(join(dirname(fileURLToPath(import.meta.url)), "osint4all-seed.json"), "utf8"));
      await setSetting("osint4all_data", JSON.stringify(seed.data));
      await setSetting("osint4all_hash", seed.hash);
      meta = JSON.stringify({ categories: seed.categories, links: seed.links, refreshedAt: new Date(0).toISOString(), changed: false, source: "embarqué" });
      await setSetting("osint4all_meta", meta);
      raw = JSON.stringify(seed.data);
    } catch { /* seed absent */ }
  }
  return { categories: raw ? JSON.parse(raw) : [], meta: meta ? JSON.parse(meta) : null };
}

// Rafraîchit si jamais fait ou si plus vieux que 30 jours.
export async function refreshOsint4allIfDue() {
  try {
    const meta = await getSetting("osint4all_meta", null);
    const m = meta ? JSON.parse(meta) : null;
    const due = !m || !m.refreshedAt || (Date.now() - new Date(m.refreshedAt).getTime()) >= 30 * 86400000;
    if (due) return await refreshOsint4all();
    return { skipped: "à jour" };
  } catch (e) { return { error: String(e.message) }; }
}
