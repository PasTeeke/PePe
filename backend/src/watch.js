// Surveillance régulière : relance périodiquement les entités surveillées et
// crée un WatchEvent quand le résultat change. Planificateur simple (setInterval).
import { prisma } from "./db.js";
import { getApiKeys } from "./settings.js";
import { getTransform, transformsFor } from "./transforms/index.js";
import { hashResult, summarize } from "./transforms/apply.js";
import { pollAllSources } from "./feeds/veille.js";
import { checkDueCollections } from "./feeds/resources.js";
import { refreshOsint4allIfDue } from "./feeds/osint4all.js";

// Exécute un transform (ou "auto") sur {type,value} SANS toucher à un graphe.
async function evaluateWatch(watch, keys) {
  const entity = { type: watch.type, value: watch.value };
  if (watch.transform && watch.transform !== "auto") {
    const tr = getTransform(watch.transform);
    if (!tr) throw new Error("transform inconnu");
    if (tr.requiresKey && !keys[tr.requiresKey]) throw new Error(`clé ${tr.requiresKey} requise`);
    return await tr.run(entity, keys);
  }
  // "auto" : agrège les résultats de tous les transforms applicables (sans clé manquante).
  const agg = { entities: [], props: {} };
  for (const meta of transformsFor(watch.type)) {
    const tr = getTransform(meta.id);
    if (!tr || (tr.requiresKey && !keys[tr.requiresKey])) continue;
    try {
      const r = await tr.run(entity, keys);
      if (r?.skipped) continue;
      for (const e of r.entities || []) agg.entities.push(e);
      if (r.props) agg.props[tr.id] = r.props;
    } catch { /* best-effort */ }
  }
  return agg;
}

export async function runWatch(watch) {
  const keys = await getApiKeys();
  const now = new Date();
  const next = new Date(now.getTime() + watch.intervalHours * 3600 * 1000);
  try {
    const result = await evaluateWatch(watch, keys);
    const hash = hashResult(result);
    const summary = summarize(result);
    if (!watch.lastHash) {
      await prisma.watchEvent.create({ data: { watchId: watch.id, kind: "baseline", summary: `Référence établie — ${summary}`, detail: result } });
    } else if (hash !== watch.lastHash) {
      await prisma.watchEvent.create({ data: { watchId: watch.id, kind: "change", summary: `Changement détecté — ${summary}`, detail: result } });
    }
    await prisma.watch.update({ where: { id: watch.id }, data: { lastHash: hash, lastSummary: summary, lastRunAt: now, nextRunAt: next } });
    return { ok: true, changed: watch.lastHash && hash !== watch.lastHash };
  } catch (e) {
    await prisma.watchEvent.create({ data: { watchId: watch.id, kind: "error", summary: `Erreur : ${String(e.message).slice(0, 120)}` } }).catch(() => {});
    await prisma.watch.update({ where: { id: watch.id }, data: { lastRunAt: now, nextRunAt: next } }).catch(() => {});
    return { ok: false, error: String(e.message) };
  }
}

let timer = null;
let veilleTick = 0;
export function startScheduler() {
  const tick = async () => {
    try {
      const due = await prisma.watch.findMany({ where: { active: true, nextRunAt: { lte: new Date() } }, take: 10 });
      for (const w of due) { console.log(`[watch] ${w.type}:${w.value} (${w.transform})`); await runWatch(w); }
    } catch (e) { console.error("[watch] tick", e.message); }
    // Veille : collecte des sources toutes les ~30 min (1 tick sur 6, le tick étant à 5 min).
    veilleTick = (veilleTick + 1) % 6;
    if (veilleTick === 1) {
      try { const r = await pollAllSources(); if (r.created) console.log(`[veille] ${r.created} nouvel(le)s item(s) sur ${r.sources} source(s)`); } catch (e) { console.error("[veille]", e.message); }
      try { const c = await checkDueCollections(); if (c.checked) console.log(`[collections] ${c.checked} ressource(s) vérifiée(s)`); } catch (e) { console.error("[collections]", e.message); }
      try { const o = await refreshOsint4allIfDue(); if (o.changed) console.log(`[osint4all] miroir mis à jour (${o.links} liens)`); } catch (e) { console.error("[osint4all]", e.message); }
    }
  };
  timer = setInterval(tick, 5 * 60 * 1000);
  setTimeout(tick, 15000); // premier passage 15 s après le démarrage
  console.log("[watch] planificateur démarré (surveillance + veille)");
}
