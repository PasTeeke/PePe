// Surveillance mensuelle de collections OSINT externes (ex. OSINT4All).
// Détection en mode HTML : on récupère la page, on NORMALISE le HTML (retrait des
// scripts, styles, commentaires et jetons volatils type Cloudflare/nonce/CSRF qui
// changent à chaque requête), puis on compare l'empreinte. Un simple drapeau
// « modifié » est levé si l'empreinte diffère.
import crypto from "node:crypto";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { publicFetch } from "../public-fetch.js";

const UA = "Mozilla/5.0 (compatible; PePe-OSINT/1.0)";

async function fetchText(url, { timeout = 25000 } = {}) {
  if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), timeout);
  try { const r = await publicFetch(url, { headers: { "User-Agent": UA, Accept: "text/html" }, signal: ctrl.signal }); return { ok: r.ok, status: r.status, text: await r.text() }; }
  finally { clearTimeout(t); }
}
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");

// Normalise le HTML pour ne comparer que le contenu stable.
function normalizeHtml(html) {
  return String(html)
    .replace(/<script[\s\S]*?<\/script>/gi, "")   // scripts
    .replace(/<style[\s\S]*?<\/style>/gi, "")      // styles
    .replace(/<!--[\s\S]*?-->/g, "")               // commentaires
    .replace(/\snonce="[^"]*"/gi, "")              // nonces CSP
    .replace(/\sintegrity="[^"]*"/gi, "")          // hashes SRI
    .replace(/<meta[^>]*(csrf|cf-2fa-verify|token|nonce)[^>]*>/gi, "") // méta volatiles
    .replace(/name="csrf-token"[^>]*content="[^"]*"/gi, "")
    .replace(/\s+/g, " ")                           // espaces
    .trim();
}

async function fingerprint(url) {
  const r = await fetchText(url);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return { hash: sha(normalizeHtml(r.text)), method: "html" };
}

export async function checkCollection(col) {
  try {
    const { hash, method } = await fingerprint(col.url);
    const now = new Date();
    const data = { lastChecked: now, lastHash: hash };
    let changed = false;
    if (col.lastHash && hash !== col.lastHash) { data.changed = true; data.lastChangedAt = now; changed = true; }
    data.note = `empreinte HTML normalisée`;
    await prisma.collection.update({ where: { id: col.id }, data });
    return { ok: true, changed, method };
  } catch (e) {
    await prisma.collection.update({ where: { id: col.id }, data: { lastChecked: new Date(), note: `erreur : ${String(e.message).slice(0, 120)}` } }).catch(() => {});
    return { ok: false, error: String(e.message) };
  }
}

// Vérifie les collections dont le dernier contrôle date de plus d'intervalDays.
export async function checkDueCollections() {
  const cols = await prisma.collection.findMany();
  let checked = 0;
  for (const c of cols) {
    const due = !c.lastChecked || (Date.now() - new Date(c.lastChecked).getTime()) >= c.intervalDays * 86400000;
    if (due) { await checkCollection(c); checked++; }
  }
  return { checked };
}
