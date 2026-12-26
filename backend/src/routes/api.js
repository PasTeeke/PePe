import { Router } from "express";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { hashPassword, checkPassword, signToken, requireAuth, requireRole } from "../auth/index.js";
import { getApiKeys, integrationsStatus, setSetting, getSetting, API_KEY_FIELDS } from "../settings.js";
import { TRANSFORMS, transformsFor, getTransform } from "../transforms/index.js";
import { applyResult, autoInvestigate, upsertEntity } from "../transforms/apply.js";
import { runWatch } from "../watch.js";
import { runTool } from "../transforms/tools.js";
import { pollSource, pollAllSources } from "../feeds/veille.js";
import { checkCollection } from "../feeds/resources.js";
import { getOsint4all, refreshOsint4all } from "../feeds/osint4all.js";

const router = Router();

// ── Auth ────────────────────────────────────────────────────────────────
router.post("/auth/login", async (req, res) => {
  const { email, password } = req.body || {};
  const user = await prisma.user.findUnique({ where: { email: String(email || "").toLowerCase() } });
  if (!user || !(await checkPassword(String(password || ""), user.password)))
    return res.status(401).json({ error: "Identifiants invalides" });
  res.json({ token: signToken(user), user: { email: user.email, name: user.name, role: user.role } });
});

router.get("/config", (_req, res) => res.json({ orgName: env.ORG_NAME }));

import { OSINT_CATALOG } from "../osint-catalog.js";
router.get("/catalog", requireAuth, (_req, res) => res.json({ catalog: OSINT_CATALOG }));

// Exécution rapide depuis le catalogue : lance un transform (ou un outil) en local
// sur une valeur, SANS créer de dossier/graphe. Renvoie le résultat brut.
router.post("/quickrun", requireAuth, requireRole("admin", "analyst"), async (req, res) => {
  const { run, tool, type, value } = req.body || {};
  if (!value) return res.status(400).json({ error: "Valeur requise" });
  const keys = await getApiKeys();
  try {
    if (tool) { return res.json({ tool, result: await runTool(tool, req.body, keys) }); }
    const tr = getTransform(run);
    if (!tr) return res.status(400).json({ error: "Transform inconnu" });
    if (tr.requiresKey && !keys[tr.requiresKey]) return res.json({ skipped: `clé ${tr.requiresKey} requise (Réglages)` });
    const result = await tr.run({ type: type || tr.inputTypes[0], value }, keys);
    await prisma.runLog.create({ data: { transform: tr.id, input: String(value), actor: req.user.email, ok: !result?.skipped, detail: "quickrun" } }).catch(() => {});
    res.json({ transform: tr.id, entities: result?.entities || [], props: result?.props || null, skipped: result?.skipped || null });
  } catch (e) { res.status(502).json({ error: String(e.message) }); }
});

router.use(requireAuth);
router.get("/me", (req, res) => res.json(req.user));

// ── Dossiers d'enquête ────────────────────────────────────────────────────
router.get("/cases", async (_req, res) => {
  const cases = await prisma.case.findMany({ orderBy: { updatedAt: "desc" }, include: { _count: { select: { entities: true, links: true } } } });
  res.json({ cases });
});
router.post("/cases", requireRole("admin", "analyst"), async (req, res) => {
  const { name, description } = req.body || {};
  if (!name) return res.status(400).json({ error: "Nom requis" });
  const c = await prisma.case.create({ data: { name: String(name).slice(0, 200), description: description || null, createdBy: req.user.email } });
  res.json(c);
});
router.get("/cases/:id", async (req, res) => {
  const c = await prisma.case.findUnique({ where: { id: req.params.id }, include: { entities: true, links: true } });
  if (!c) return res.status(404).json({ error: "Dossier introuvable" });
  res.json(c);
});
router.delete("/cases/:id", requireRole("admin", "analyst"), async (req, res) => {
  await prisma.case.delete({ where: { id: req.params.id } }).catch(() => {});
  res.json({ ok: true });
});

// ── Entités & liens ─────────────────────────────────────────────────────

router.post("/cases/:id/entities", requireRole("admin", "analyst"), async (req, res) => {
  const { type, value, label, x, y } = req.body || {};
  if (!type || !value) return res.status(400).json({ error: "type et value requis" });
  const e = await upsertEntity(req.params.id, { type, value, label, x, y });
  await prisma.case.update({ where: { id: req.params.id }, data: { updatedAt: new Date() } }).catch(() => {});
  res.json(e);
});
router.patch("/entities/:id", requireRole("admin", "analyst"), async (req, res) => {
  const { x, y, label, props } = req.body || {};
  const e = await prisma.entity.update({ where: { id: req.params.id }, data: { x, y, label, props } }).catch(() => null);
  res.json(e || {});
});
router.delete("/entities/:id", requireRole("admin", "analyst"), async (req, res) => {
  const e = await prisma.entity.findUnique({ where: { id: req.params.id } });
  if (e) { await prisma.link.deleteMany({ where: { OR: [{ fromId: e.id }, { toId: e.id }] } }); await prisma.entity.delete({ where: { id: e.id } }).catch(() => {}); }
  res.json({ ok: true });
});
router.post("/cases/:id/links", requireRole("admin", "analyst"), async (req, res) => {
  const { fromId, toId, relation } = req.body || {};
  const l = await prisma.link.upsert({
    where: { caseId_fromId_toId_relation: { caseId: req.params.id, fromId, toId, relation: relation || "lié" } },
    update: {}, create: { caseId: req.params.id, fromId, toId, relation: relation || "lié" },
  }).catch(() => null);
  res.json(l || {});
});

// ── Transforms (Maltego-like) ──────────────────────────────────────────────
router.get("/transforms", (_req, res) => res.json({ transforms: TRANSFORMS.map((t) => ({ id: t.id, name: t.name, inputTypes: t.inputTypes, requiresKey: t.requiresKey || null })) }));
router.get("/entities/:id/transforms", async (req, res) => {
  const e = await prisma.entity.findUnique({ where: { id: req.params.id } });
  if (!e) return res.status(404).json({ error: "Entité introuvable" });
  res.json({ transforms: transformsFor(e.type) });
});

// Exécute un transform sur une entité : crée les nouvelles entités + liens, renvoie le delta.
router.post("/entities/:id/run/:transform", requireRole("admin", "analyst"), async (req, res) => {
  const e = await prisma.entity.findUnique({ where: { id: req.params.id } });
  if (!e) return res.status(404).json({ error: "Entité introuvable" });
  const tr = getTransform(req.params.transform);
  if (!tr || !tr.inputTypes.includes(e.type)) return res.status(400).json({ error: "Transform inapplicable" });
  const keys = await getApiKeys();
  let result;
  try { result = await tr.run({ type: e.type, value: e.value, props: e.props }, keys); }
  catch (err) {
    await prisma.runLog.create({ data: { caseId: e.caseId, transform: tr.id, input: e.value, actor: req.user.email, ok: false, detail: String(err.message).slice(0, 300) } }).catch(() => {});
    return res.status(502).json({ error: String(err.message) });
  }
  if (result?.skipped) {
    await prisma.runLog.create({ data: { caseId: e.caseId, transform: tr.id, input: e.value, actor: req.user.email, ok: false, detail: result.skipped } }).catch(() => {});
    return res.json({ skipped: result.skipped, entities: [], links: [] });
  }
  // Enrichit la source + applique le delta (logique partagée).
  const { entities: createdEntities, links: createdLinks } = await applyResult(e.caseId, e, result, tr.id);
  await prisma.case.update({ where: { id: e.caseId }, data: { updatedAt: new Date() } }).catch(() => {});
  await prisma.runLog.create({ data: { caseId: e.caseId, transform: tr.id, input: e.value, actor: req.user.email, ok: true, detail: `${createdEntities.length} entité(s), ${createdLinks.length} lien(s)` } }).catch(() => {});
  const srcEntity = await prisma.entity.findUnique({ where: { id: e.id } });
  res.json({ source: srcEntity, entities: createdEntities, links: createdLinks, props: result?.props || null });
});

// ── Enquête auto : donne une info, PePe passe tous les transforms applicables ──
router.post("/cases/:id/auto", requireRole("admin", "analyst"), async (req, res) => {
  const { type, value, label, deep } = req.body || {};
  if (!type || !value) return res.status(400).json({ error: "type et value requis" });
  try {
    const report = await autoInvestigate(req.params.id, { type, value, label }, { deep: !!deep });
    res.json(report);
  } catch (e) { res.status(500).json({ error: String(e.message) }); }
});

// ── Surveillance ───────────────────────────────────────────────────────────
router.get("/watches", async (_req, res) => {
  const watches = await prisma.watch.findMany({ orderBy: { createdAt: "desc" }, include: { _count: { select: { events: true } } } });
  res.json({ watches });
});
router.post("/watches", requireRole("admin", "analyst"), async (req, res) => {
  const { type, value, transform = "auto", intervalHours = 24 } = req.body || {};
  if (!type || !value) return res.status(400).json({ error: "type et value requis" });
  try {
    const w = await prisma.watch.create({ data: { type, value: String(value), transform, intervalHours: Math.max(1, Math.min(720, parseInt(intervalHours, 10) || 24)), createdBy: req.user.email, nextRunAt: new Date() } });
    res.json(w);
  } catch (e) { res.status(400).json({ error: "Cette surveillance existe déjà" }); }
});
router.patch("/watches/:id", requireRole("admin", "analyst"), async (req, res) => {
  const { active, intervalHours } = req.body || {};
  const data = {};
  if (active !== undefined) data.active = !!active;
  if (intervalHours !== undefined) data.intervalHours = Math.max(1, Math.min(720, parseInt(intervalHours, 10) || 24));
  const w = await prisma.watch.update({ where: { id: req.params.id }, data }).catch(() => null);
  res.json(w || {});
});
router.delete("/watches/:id", requireRole("admin", "analyst"), async (req, res) => {
  await prisma.watch.delete({ where: { id: req.params.id } }).catch(() => {});
  res.json({ ok: true });
});
router.post("/watches/:id/run", requireRole("admin", "analyst"), async (req, res) => {
  const w = await prisma.watch.findUnique({ where: { id: req.params.id } });
  if (!w) return res.status(404).json({ error: "Surveillance introuvable" });
  res.json(await runWatch(w));
});
router.get("/watch-events", async (req, res) => {
  const events = await prisma.watchEvent.findMany({ orderBy: { createdAt: "desc" }, take: 100, include: { watch: { select: { type: true, value: true, transform: true } } } });
  res.json({ events });
});
router.post("/watch-events/seen", requireRole("admin", "analyst"), async (req, res) => {
  await prisma.watchEvent.updateMany({ where: { id: { in: req.body?.ids || [] } }, data: { seen: true } });
  res.json({ ok: true });
});

// ── Outils à la carte (EXIF, QR, dorks, permutations) ──────────────────────
router.post("/tools/:tool", requireRole("admin", "analyst"), async (req, res) => {
  try { res.json(await runTool(req.params.tool, req.body || {}, await getApiKeys())); }
  catch (err) { res.status(400).json({ error: String(err.message) }); }
});

// ── Réglages / clés API ─────────────────────────────────────────────────
router.get("/settings", async (_req, res) => {
  res.json({ integrations: await integrationsStatus(), allowEgress: env.ALLOW_EGRESS });
});
router.put("/settings/keys", requireRole("admin"), async (req, res) => {
  const body = req.body || {};
  for (const f of API_KEY_FIELDS) if (Object.prototype.hasOwnProperty.call(body, f)) await setSetting(f, String(body[f] ?? "").trim());
  res.json({ integrations: await integrationsStatus() });
});

// ── Export d'un dossier (rapport JSON) ─────────────────────────────────────
router.get("/cases/:id/export", async (req, res) => {
  const c = await prisma.case.findUnique({ where: { id: req.params.id }, include: { entities: true, links: true } });
  if (!c) return res.status(404).json({ error: "Dossier introuvable" });
  res.setHeader("Content-Disposition", `attachment; filename="pepe-${c.id}.json"`);
  res.json({ exportedAt: new Date().toISOString(), case: { name: c.name, description: c.description }, entities: c.entities, links: c.links });
});

// ── Veille OSINT (sources, items, item→dossier) ─────────────────────────────
router.get("/veille/sources", requireAuth, async (_req, res) => {
  const sources = await prisma.source.findMany({ orderBy: { createdAt: "asc" }, include: { _count: { select: { items: true } } } });
  res.json({ sources });
});
router.post("/veille/sources", requireRole("admin", "analyst"), async (req, res) => {
  const { kind, name, url } = req.body || {};
  if (!["rss", "reddit"].includes(kind) || !url) return res.status(400).json({ error: "kind (rss/reddit) et url requis" });
  try { const s = await prisma.source.create({ data: { kind, name: name || url, url: String(url).trim() } }); res.json(s); }
  catch { res.status(400).json({ error: "Source déjà présente" }); }
});
router.patch("/veille/sources/:id", requireRole("admin", "analyst"), async (req, res) => {
  const { enabled, name } = req.body || {}; const data = {};
  if (enabled !== undefined) data.enabled = !!enabled;
  if (name !== undefined) data.name = name;
  const s = await prisma.source.update({ where: { id: req.params.id }, data }).catch(() => null); res.json(s || {});
});
router.delete("/veille/sources/:id", requireRole("admin", "analyst"), async (req, res) => { await prisma.source.delete({ where: { id: req.params.id } }).catch(() => {}); res.json({ ok: true }); });
router.post("/veille/sources/:id/poll", requireRole("admin", "analyst"), async (req, res) => {
  const s = await prisma.source.findUnique({ where: { id: req.params.id } });
  if (!s) return res.status(404).json({ error: "Source introuvable" });
  res.json(await pollSource(s));
});
router.post("/veille/poll", requireRole("admin", "analyst"), async (_req, res) => res.json(await pollAllSources()));

router.get("/veille/items", requireAuth, async (req, res) => {
  const { status, tag, q, take = 60, skip = 0 } = req.query;
  const where = {};
  if (status) where.status = status;
  if (tag) where.tags = { has: String(tag) };
  if (q) where.OR = [{ title: { contains: String(q), mode: "insensitive" } }, { content: { contains: String(q), mode: "insensitive" } }];
  const [total, items] = await Promise.all([
    prisma.veilleItem.count({ where }),
    prisma.veilleItem.findMany({ where, orderBy: { publishedAt: "desc" }, take: Math.min(Number(take), 200), skip: Number(skip), include: { source: { select: { name: true, kind: true } } } }),
  ]);
  res.json({ total, items });
});
router.patch("/veille/items/:id", requireRole("admin", "analyst"), async (req, res) => {
  const { status, tags } = req.body || {}; const data = {};
  if (status !== undefined) data.status = status;
  if (Array.isArray(tags)) data.tags = tags;
  const it = await prisma.veilleItem.update({ where: { id: req.params.id }, data }).catch(() => null); res.json(it || {});
});
router.delete("/veille/items/:id", requireRole("admin", "analyst"), async (req, res) => { await prisma.veilleItem.delete({ where: { id: req.params.id } }).catch(() => {}); res.json({ ok: true }); });
router.get("/veille/tags", requireAuth, async (_req, res) => {
  const items = await prisma.veilleItem.findMany({ select: { tags: true }, take: 2000 });
  const counts = {}; for (const it of items) for (const t of it.tags) counts[t] = (counts[t] || 0) + 1;
  res.json({ tags: Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([tag, n]) => ({ tag, n })) });
});
// Promouvoir un item de veille en entité d'un dossier (le lien natif veille → enquête).
router.post("/veille/items/:id/to-case", requireRole("admin", "analyst"), async (req, res) => {
  const it = await prisma.veilleItem.findUnique({ where: { id: req.params.id } });
  if (!it) return res.status(404).json({ error: "Item introuvable" });
  let { caseId, caseName } = req.body || {};
  if (!caseId) {
    if (!caseName) return res.status(400).json({ error: "caseId ou caseName requis" });
    const c = await prisma.case.create({ data: { name: caseName, description: "Créé depuis la veille", createdBy: req.user.email } });
    caseId = c.id;
  }
  // Détermine le type d'entité à partir de l'URL.
  let type = "url", value = it.url || it.title;
  try { const h = new URL(it.url).hostname; if (h) { type = "domain"; value = h; } } catch {}
  const entity = await upsertEntity(caseId, { type, value, label: it.title?.slice(0, 60), origin: "veille" });
  await prisma.veilleItem.update({ where: { id: it.id }, data: { caseId, status: "épinglé" } }).catch(() => {});
  await prisma.case.update({ where: { id: caseId }, data: { updatedAt: new Date() } }).catch(() => {});
  res.json({ caseId, entity });
});

// ── Collections externes surveillées (OSINT4All…) ───────────────────────────
router.get("/collections", requireAuth, async (_req, res) => {
  const collections = await prisma.collection.findMany({ orderBy: { createdAt: "asc" } });
  res.json({ collections });
});
router.post("/collections", requireRole("admin", "analyst"), async (req, res) => {
  const { name, url, intervalDays } = req.body || {};
  if (!name || !url) return res.status(400).json({ error: "nom et url requis" });
  try { const c = await prisma.collection.create({ data: { name, url: String(url).trim(), intervalDays: Math.max(1, Math.min(365, parseInt(intervalDays, 10) || 30)) } }); res.json(c); }
  catch { res.status(400).json({ error: "Collection déjà présente (URL)" }); }
});
router.delete("/collections/:id", requireRole("admin", "analyst"), async (req, res) => { await prisma.collection.delete({ where: { id: req.params.id } }).catch(() => {}); res.json({ ok: true }); });
router.post("/collections/:id/check", requireRole("admin", "analyst"), async (req, res) => {
  const c = await prisma.collection.findUnique({ where: { id: req.params.id } });
  if (!c) return res.status(404).json({ error: "Collection introuvable" });
  res.json(await checkCollection(c));
});
// Accuser réception d'un changement (baisse le drapeau).
router.post("/collections/:id/seen", requireRole("admin", "analyst"), async (req, res) => {
  await prisma.collection.update({ where: { id: req.params.id }, data: { changed: false } }).catch(() => {});
  res.json({ ok: true });
});

// ── OSINT4All (miroir des liens, rendu au style PePe) ───────────────────────
router.get("/osint4all", requireAuth, async (_req, res) => {
  res.json(await getOsint4all());
});
router.post("/osint4all/refresh", requireRole("admin", "analyst"), async (_req, res) => {
  try { res.json(await refreshOsint4all()); }
  catch (e) { res.status(502).json({ error: String(e.message) }); }
});

// ── Notes & pièces jointes (dossier ou entité, fichiers sur disque) ─────────
import { mkdir, writeFile, readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
const ATT_DIR = join(env.DATA_DIR, "attachments");

router.get("/notes", requireAuth, async (req, res) => {
  const { caseId, entityId } = req.query;
  const where = {};
  if (caseId) where.caseId = String(caseId);
  if (entityId) where.entityId = String(entityId);
  const notes = await prisma.note.findMany({ where, orderBy: { createdAt: "desc" } });
  res.json({ notes });
});
router.post("/notes", requireRole("admin", "analyst"), async (req, res) => {
  const { caseId, entityId, body } = req.body || {};
  if (!body || (!caseId && !entityId)) return res.status(400).json({ error: "body + caseId ou entityId requis" });
  const note = await prisma.note.create({ data: { caseId: caseId || null, entityId: entityId || null, body: String(body).slice(0, 10000), createdBy: req.user.email } });
  res.json(note);
});
router.delete("/notes/:id", requireRole("admin", "analyst"), async (req, res) => { await prisma.note.delete({ where: { id: req.params.id } }).catch(() => {}); res.json({ ok: true }); });

router.get("/attachments", requireAuth, async (req, res) => {
  const { caseId, entityId } = req.query;
  const where = {};
  if (caseId) where.caseId = String(caseId);
  if (entityId) where.entityId = String(entityId);
  const attachments = await prisma.attachment.findMany({ where, orderBy: { createdAt: "desc" }, select: { id: true, filename: true, mime: true, size: true, createdAt: true, createdBy: true } });
  res.json({ attachments });
});
// Upload en base64 (data URL ou brut) → écrit sur le volume disque.
router.post("/attachments", requireRole("admin", "analyst"), async (req, res) => {
  const { caseId, entityId, filename, data } = req.body || {};
  if (!data || !filename || (!caseId && !entityId)) return res.status(400).json({ error: "data + filename + caseId/entityId requis" });
  const m = String(data).match(/^data:([^;]+);base64,(.*)$/);
  const b64 = m ? m[2] : String(data).replace(/^base64,/, "");
  const mime = m ? m[1] : (req.body.mime || "application/octet-stream");
  const buf = Buffer.from(b64, "base64");
  if (buf.length > 20 * 1024 * 1024) return res.status(413).json({ error: "Fichier trop volumineux (max 20 Mo)" });
  const id = "att_" + Math.random().toString(36).slice(2, 12);
  const safe = String(filename).replace(/[^\w.\-]+/g, "_").slice(0, 100);
  const rel = `${id}_${safe}`;
  try {
    await mkdir(ATT_DIR, { recursive: true });
    await writeFile(join(ATT_DIR, rel), buf);
    const att = await prisma.attachment.create({ data: { caseId: caseId || null, entityId: entityId || null, filename: safe, mime, size: buf.length, path: rel, createdBy: req.user.email } });
    res.json({ id: att.id, filename: att.filename, size: att.size, mime: att.mime });
  } catch (e) { res.status(500).json({ error: "Écriture disque impossible : " + String(e.message) }); }
});
router.get("/attachments/:id", requireAuth, async (req, res) => {
  const att = await prisma.attachment.findUnique({ where: { id: req.params.id } });
  if (!att) return res.status(404).json({ error: "Pièce jointe introuvable" });
  try {
    const buf = await readFile(join(ATT_DIR, att.path));
    // Toujours téléchargé, jamais affiché : une page HTML ou un SVG s'exécuterait avec la session du lecteur.
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Disposition", `attachment; filename="${att.filename}"`);
    res.send(buf);
  } catch { res.status(410).json({ error: "Fichier absent du disque" }); }
});
router.delete("/attachments/:id", requireRole("admin", "analyst"), async (req, res) => {
  const att = await prisma.attachment.findUnique({ where: { id: req.params.id } });
  if (att) { await unlink(join(ATT_DIR, att.path)).catch(() => {}); await prisma.attachment.delete({ where: { id: att.id } }).catch(() => {}); }
  res.json({ ok: true });
});

export default router;
