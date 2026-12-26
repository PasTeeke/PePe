// Veille OSINT dans PePe : collecte RSS / Reddit. Chaque connecteur
// renvoie des items { title, url, content, author, publishedAt } ; dédoublonnage par hash.
import crypto from "node:crypto";
import { XMLParser } from "fast-xml-parser";
import { prisma } from "../db.js";
import { env } from "../env.js";
import { publicFetch } from "../public-fetch.js";

const UA = "PePe-OSINT/1.0 (veille)";
const parser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: "@_" });
const hashItem = (s) => crypto.createHash("sha256").update(s).digest("hex").slice(0, 40);
const clip = (s, n = 500) => (s ? String(s).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, n) : null);

async function fetchText(url, { headers = {}, timeout = 20000 } = {}) {
  if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
  const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), timeout);
  try { const r = await publicFetch(url, { headers: { "User-Agent": UA, ...headers }, signal: ctrl.signal }); return { ok: r.ok, status: r.status, text: await r.text() }; }
  finally { clearTimeout(t); }
}

async function collectRss(source) {
  const r = await fetchText(source.url);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const doc = parser.parse(r.text);
  const ch = doc?.rss?.channel || doc?.feed || {};
  const raw = ch.item || ch.entry || [];
  const arr = Array.isArray(raw) ? raw : [raw];
  return arr.filter(Boolean).map((it) => {
    const link = typeof it.link === "object" ? (it.link?.["@_href"] || it.link?.[0]?.["@_href"]) : it.link;
    return {
      title: clip(it.title?.["#text"] || it.title, 300) || "(sans titre)",
      url: link || it.guid?.["#text"] || it.guid || it.id || null,
      content: clip(it.description || it.summary || it.content?.["#text"] || it.content),
      author: clip(it["dc:creator"] || it.author?.name || it.author, 120),
      publishedAt: it.pubDate || it.published || it.updated ? new Date(it.pubDate || it.published || it.updated) : null,
    };
  });
}

async function collectReddit(source) {
  const sub = source.url.replace(/^\/?r\//, "").replace(/\/$/, "");
  const r = await fetchText(`https://www.reddit.com/r/${encodeURIComponent(sub)}/new.json?limit=25`, { headers: { Accept: "application/json" } });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  let data = {}; try { data = JSON.parse(r.text); } catch { throw new Error("réponse Reddit illisible"); }
  return (data?.data?.children || []).map((c) => c.data).filter(Boolean).map((p) => ({
    title: clip(p.title, 300) || "(sans titre)",
    url: p.url && !p.url.includes("reddit.com") ? p.url : `https://www.reddit.com${p.permalink}`,
    content: clip(p.selftext, 500), author: p.author ? `u/${p.author}` : null,
    publishedAt: p.created_utc ? new Date(p.created_utc * 1000) : null,
  }));
}

const COLLECTORS = { rss: collectRss, reddit: collectReddit };

export async function pollSource(source) {
  const fn = COLLECTORS[source.kind];
  if (!fn) return { error: "type inconnu" };
  let created = 0;
  try {
    const items = await fn(source);
    for (const it of items) {
      if (!it.url && !it.title) continue;
      const hash = hashItem(`${source.id}|${it.url || it.title}`);
      try { await prisma.veilleItem.create({ data: { sourceId: source.id, title: it.title, url: it.url, content: it.content, author: it.author, publishedAt: it.publishedAt || new Date(), hash } }); created++; }
      catch { /* doublon */ }
    }
    await prisma.source.update({ where: { id: source.id }, data: { lastPolledAt: new Date(), lastError: null } });
    return { created };
  } catch (e) {
    await prisma.source.update({ where: { id: source.id }, data: { lastPolledAt: new Date(), lastError: String(e.message).slice(0, 200) } }).catch(() => {});
    return { error: String(e.message) };
  }
}

export async function pollAllSources() {
  const sources = await prisma.source.findMany({ where: { enabled: true } });
  let total = 0;
  for (const s of sources) { const r = await pollSource(s); total += r.created || 0; }
  return { sources: sources.length, created: total };
}
