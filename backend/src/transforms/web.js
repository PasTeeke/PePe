// Transforms web / infra / géo — API 100% gratuites (sans clé sauf indiqué).
import { env } from "../env.js";

const UA = "PePe-OSINT/1.0";
async function jget(url, { headers = {}, timeout = 25000 } = {}) {
  if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { headers: { "User-Agent": UA, Accept: "application/json", ...headers }, signal: ctrl.signal });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch {}
    return { ok: res.ok, status: res.status, json, text };
  } finally { clearTimeout(t); }
}
const hostOf = (v) => { try { return new URL(v).hostname; } catch { return String(v); } };

export const WEB_TRANSFORMS = [
  // ── urlscan.io : scan public d'un domaine → IP, domaines, technologies ────
  {
    id: "urlscan", name: "urlscan.io (scans publics)", inputTypes: ["domain", "url"],
    async run(e) {
      const host = e.type === "url" ? hostOf(e.value) : e.value;
      const r = await jget(`https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(host)}&size=20`);
      const results = r.json?.results || [];
      const ips = new Set(), domains = new Set(), pages = [];
      for (const it of results) {
        if (it.page?.ip) ips.add(it.page.ip);
        if (it.page?.domain) domains.add(String(it.page.domain).toLowerCase());
        if (it.result) pages.push(it.result);
      }
      const entities = []; const links = [];
      for (const ip of [...ips].slice(0, 20)) { entities.push({ type: "ip", value: ip }); links.push({ to: { type: "ip", value: ip }, relation: "vu par urlscan" }); }
      for (const d of [...domains].slice(0, 30)) if (d !== host) { entities.push({ type: "domain", value: d }); links.push({ to: { type: "domain", value: d }, relation: "domaine lié" }); }
      return { entities, links, props: { scans: results.length, dernier: pages[0] || null } };
    },
  },

  // ── Wayback Machine : présence dans les archives + URLs historiques ───────
  {
    id: "wayback", name: "Wayback Machine (archives)", inputTypes: ["domain", "url"],
    async run(e) {
      const host = e.type === "url" ? hostOf(e.value) : e.value;
      const r = await jget(`http://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(host)}*&output=json&fl=original&collapse=urlkey&limit=50`, { timeout: 30000 });
      const rows = Array.isArray(r.json) ? r.json.slice(1) : [];
      const urls = [...new Set(rows.map((x) => x[0]).filter(Boolean))].slice(0, 40);
      const entities = urls.map((u) => ({ type: "url", value: u, label: u.slice(0, 60) }));
      return { entities, links: entities.map((x) => ({ to: { type: "url", value: x.value }, relation: "archivé" })), props: { urls_archivees: urls.length } };
    },
  },

  // ── HackerTarget : sous-domaines (comme RapidDNS) — API gratuite limitée ──
  {
    id: "ht_subdomains", name: "Sous-domaines & IP (HackerTarget)", inputTypes: ["domain"],
    async run(e) {
      const r = await jget(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(e.value)}`);
      if (/error|API count exceeded/i.test(r.text || "")) return { skipped: "quota HackerTarget atteint" };
      const entities = []; const links = [];
      for (const line of (r.text || "").split("\n")) {
        const [host, ip] = line.split(","); if (!host) continue;
        entities.push({ type: "domain", value: host.trim().toLowerCase() }); links.push({ to: { type: "domain", value: host.trim().toLowerCase() }, relation: "sous-domaine" });
        if (ip) { entities.push({ type: "ip", value: ip.trim() }); links.push({ to: { type: "ip", value: ip.trim() }, relation: "résout vers" }); }
      }
      return { entities, links, props: { entrees: entities.length } };
    },
  },
  // Reverse IP : autres domaines hébergés sur la même IP.
  {
    id: "ht_reverseip", name: "Reverse IP (domaines co-hébergés)", inputTypes: ["ip"],
    async run(e) {
      const r = await jget(`https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(e.value)}`);
      if (/error|API count exceeded/i.test(r.text || "")) return { skipped: "quota HackerTarget atteint" };
      const domains = [...new Set((r.text || "").split("\n").map((x) => x.trim().toLowerCase()).filter(Boolean))].slice(0, 50);
      const entities = domains.map((d) => ({ type: "domain", value: d }));
      return { entities, links: entities.map((x) => ({ to: { type: "domain", value: x.value }, relation: "co-hébergé" })), props: { domaines: domains.length } };
    },
  },

  // ── BGPView : IP → ASN/org, ASN → préfixes ────────────────────────────────
  {
    id: "bgpview_ip", name: "ASN & réseau de l'IP (BGPView)", inputTypes: ["ip"],
    async run(e) {
      const r = await jget(`https://api.bgpview.io/ip/${encodeURIComponent(e.value)}`);
      const d = r.json?.data || {};
      const entities = []; const links = [];
      for (const pfx of d.prefixes || []) {
        const asn = pfx.asn?.asn; if (asn) { const v = `AS${asn}`; entities.push({ type: "asn", value: v, label: pfx.asn?.name }); links.push({ to: { type: "asn", value: v }, relation: "annoncé par" }); }
      }
      return { entities, links, props: { ptr: d.ptr_record, prefixe: d.prefixes?.[0]?.prefix, org: d.prefixes?.[0]?.asn?.description } };
    },
  },
  {
    id: "bgpview_asn", name: "Préfixes de l'ASN (BGPView)", inputTypes: ["asn"],
    async run(e) {
      const asn = String(e.value).replace(/\D/g, "");
      const r = await jget(`https://api.bgpview.io/asn/${asn}/prefixes`);
      const v4 = r.json?.data?.ipv4_prefixes || [];
      const entities = v4.slice(0, 40).map((p) => ({ type: "netblock", value: p.prefix, label: p.description || p.prefix }));
      return { entities, links: entities.map((x) => ({ to: { type: "netblock", value: x.value }, relation: "préfixe" })), props: { prefixes_v4: v4.length } };
    },
  },

  // ── GEOINT : points d'intérêt autour d'une coordonnée (Overpass/OSM) ──────
  // Entité "geo" au format "lat,lon".
  {
    id: "overpass_nearby", name: "Lieux proches (OpenStreetMap)", inputTypes: ["geo"],
    async run(e) {
      const [lat, lon] = String(e.value).split(",").map((x) => parseFloat(x.trim()));
      if (!isFinite(lat) || !isFinite(lon)) return { skipped: "format attendu : lat,lon" };
      const q = `[out:json][timeout:20];(node(around:300,${lat},${lon})[amenity];node(around:300,${lat},${lon})[shop];);out center 30;`;
      const r = await jget(`https://overpass-api.de/api/interpreter?data=${encodeURIComponent(q)}`, { timeout: 30000 });
      const els = r.json?.elements || [];
      const entities = els.slice(0, 30).map((el) => ({ type: "place", value: `${el.tags?.name || el.tags?.amenity || el.tags?.shop || "lieu"} @${el.lat?.toFixed(5)},${el.lon?.toFixed(5)}`, label: el.tags?.name || el.tags?.amenity || el.tags?.shop, props: { tags: el.tags } }));
      return { entities, links: entities.map((x) => ({ to: { type: "place", value: x.value }, relation: "à proximité" })), props: { lieux: entities.length } };
    },
  },
];
