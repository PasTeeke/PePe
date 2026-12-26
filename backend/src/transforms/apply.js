// Logique partagée d'exécution des transforms : appliquer un résultat au graphe,
// calculer une empreinte (surveillance), et orchestrer une "enquête auto".
import crypto from "node:crypto";
import { prisma } from "../db.js";
import { getApiKeys } from "../settings.js";
import { TRANSFORMS, transformsFor, getTransform } from "./index.js";

export async function upsertEntity(caseId, { type, value, label, props, origin = "manuel", x, y }) {
  return prisma.entity.upsert({
    where: { caseId_type_value: { caseId, type, value: String(value) } },
    update: { label: label ?? undefined, props: props ?? undefined },
    create: { caseId, type, value: String(value), label: label || null, props: props || undefined, origin, x, y },
  });
}

// Applique le delta d'un transform (entités + liens) au graphe d'un dossier.
export async function applyResult(caseId, srcEntity, result, transformId) {
  if (result?.props) await prisma.entity.update({ where: { id: srcEntity.id }, data: { props: { ...(srcEntity.props || {}), ...result.props } } }).catch(() => {});
  const createdEntities = [];
  for (const ne of result?.entities || []) createdEntities.push(await upsertEntity(caseId, { ...ne, origin: `transform:${transformId}` }));
  const createdLinks = [];
  for (const lk of result?.links || []) {
    const target = createdEntities.find((c) => c.type === lk.to.type && c.value === String(lk.to.value));
    if (!target) continue;
    const l = await prisma.link.upsert({
      where: { caseId_fromId_toId_relation: { caseId, fromId: srcEntity.id, toId: target.id, relation: lk.relation || "lié" } },
      update: {}, create: { caseId, fromId: srcEntity.id, toId: target.id, relation: lk.relation || "lié" },
    }).catch(() => null);
    if (l) createdLinks.push(l);
  }
  return { entities: createdEntities, links: createdLinks };
}

// Empreinte stable d'un résultat (pour la détection de changement en surveillance).
export function hashResult(result) {
  const norm = {
    entities: (result?.entities || []).map((e) => `${e.type}:${e.value}`).sort(),
    props: result?.props ? Object.fromEntries(Object.entries(result.props).sort()) : {},
  };
  return crypto.createHash("sha256").update(JSON.stringify(norm)).digest("hex");
}

// Résumé lisible d'un résultat.
export function summarize(result) {
  const n = (result?.entities || []).length;
  const p = result?.props ? Object.entries(result.props).filter(([, v]) => v != null && v !== "").slice(0, 4).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v).slice(0, 40) : v}`).join(", ") : "";
  return [n ? `${n} entité(s)` : "", p].filter(Boolean).join(" · ") || "aucun résultat";
}

// ── Enquête auto : lance tous les transforms applicables sur l'entité source ──
// Transforms "sûrs" pour la cascade en profondeur (peu coûteux, pas de clé).
const CASCADE_SAFE = new Set(["dns_records", "ip_geo", "ip_reverse", "url_to_domain", "email_pivot", "fr_company_detail"]);

export async function autoInvestigate(caseId, seed, { deep = false } = {}) {
  const keys = await getApiKeys();
  const src = await upsertEntity(caseId, { type: seed.type, value: seed.value, label: seed.label });
  const report = { ran: [], skipped: [], errors: [], entities: 0 };
  const runOne = async (entity, transformList) => {
    for (const meta of transformList) {
      const tr = getTransform(meta.id);
      if (!tr) continue;
      if (tr.requiresKey && !keys[tr.requiresKey]) { report.skipped.push(`${tr.id} (clé ${tr.requiresKey})`); continue; }
      try {
        const result = await tr.run({ type: entity.type, value: entity.value, props: entity.props }, keys);
        if (result?.skipped) { report.skipped.push(`${tr.id} (${result.skipped})`); continue; }
        const delta = await applyResult(caseId, entity, result, tr.id);
        report.ran.push(tr.id); report.entities += delta.entities.length;
        if (deep) {
          for (const ne of delta.entities.slice(0, 12)) {
            const sub = transformsFor(ne.type).filter((t) => CASCADE_SAFE.has(t.id));
            if (sub.length) await runOne(ne, sub);
          }
        }
      } catch (e) { report.errors.push(`${tr.id}: ${String(e.message).slice(0, 80)}`); }
    }
  };
  await runOne(src, transformsFor(seed.type));
  await prisma.case.update({ where: { id: caseId }, data: { updatedAt: new Date() } }).catch(() => {});
  await prisma.runLog.create({ data: { caseId, transform: "auto", input: seed.value, ok: true, detail: `auto: ${report.ran.length} transform(s), ${report.entities} entité(s)` } }).catch(() => {});
  return report;
}
