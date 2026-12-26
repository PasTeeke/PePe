import { prisma } from "./db.js";
import { env } from "./env.js";

export async function getSetting(key, def = null) {
  const s = await prisma.setting.findUnique({ where: { key } });
  return s ? s.value : def;
}
export async function setSetting(key, value) {
  return prisma.setting.upsert({ where: { key }, update: { value: String(value) }, create: { key, value: String(value) } });
}
export async function getSettings(keys) {
  const rows = await prisma.setting.findMany({ where: { key: { in: keys } } });
  const out = {};
  for (const r of rows) out[r.key] = r.value;
  return out;
}

// Clés API réglables dans l'interface — priorité interface, repli sur .env.
export const API_KEY_FIELDS = ["shodan_api_key", "hunter_api_key", "hibp_api_key", "github_token", "vt_api_key", "instagram_sessionid"];

export async function getApiKeys() {
  const k = await getSettings(API_KEY_FIELDS);
  return {
    shodan: k.shodan_api_key || env.SHODAN_API_KEY || "",
    hunter: k.hunter_api_key || env.HUNTER_API_KEY || "",
    hibp: k.hibp_api_key || env.HIBP_API_KEY || "",
    github: k.github_token || env.GITHUB_TOKEN || "",
    vt: k.vt_api_key || env.VT_API_KEY || "",
    igSession: k.instagram_sessionid || process.env.INSTAGRAM_SESSIONID || "",
  };
}

export async function integrationsStatus() {
  const k = await getSettings(API_KEY_FIELDS);
  const src = (ui, ev) => (ui ? "interface" : ev ? "env" : null);
  return {
    shodan: { configured: !!(k.shodan_api_key || env.SHODAN_API_KEY), source: src(k.shodan_api_key, env.SHODAN_API_KEY) },
    hunter: { configured: !!(k.hunter_api_key || env.HUNTER_API_KEY), source: src(k.hunter_api_key, env.HUNTER_API_KEY) },
    hibp: { configured: !!(k.hibp_api_key || env.HIBP_API_KEY), source: src(k.hibp_api_key, env.HIBP_API_KEY) },
    github: { configured: !!(k.github_token || env.GITHUB_TOKEN), source: src(k.github_token, env.GITHUB_TOKEN) },
    vt: { configured: !!(k.vt_api_key || env.VT_API_KEY), source: src(k.vt_api_key, env.VT_API_KEY) },
    instagram: { configured: !!(k.instagram_sessionid || process.env.INSTAGRAM_SESSIONID), source: src(k.instagram_sessionid, process.env.INSTAGRAM_SESSIONID) },
  };
}
