// Moteur de "transforms" façon Maltego : chaque transform reçoit une entité
// { type, value, props } et renvoie { entities:[{type,value,label?,props?}], links:[{to:{type,value}, relation}] }.
// Les nouvelles entités sont reliées à l'entité d'origine par un lien.
import dns from "node:dns/promises";
import { env } from "../env.js";
import { CLI_TRANSFORMS } from "./cli.js";
import { FINANCE_TRANSFORMS } from "./finance.js";
import { WEB_TRANSFORMS } from "./web.js";
import { PEOPLE_TRANSFORMS } from "./people.js";

const UA = "PePe-OSINT/1.0";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function jget(url, { headers = {}, timeout = 20000 } = {}) {
  if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { headers: { "User-Agent": UA, Accept: "application/json", ...headers }, signal: ctrl.signal });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch { /* pas du JSON */ }
    return { ok: res.ok, status: res.status, json, text };
  } finally { clearTimeout(t); }
}

const isIp = (v) => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(v) || /:/.test(v);
const domainOf = (v) => { try { return new URL(v).hostname; } catch { return String(v).replace(/^.*@/, ""); } };

// ─────────────────────────────────────────────────────────────────────────
// Registre des transforms. inputTypes = types d'entité sur lesquels il agit.
// requiresKey = clé nécessaire (sinon dormant, signalé à l'UI).
// ─────────────────────────────────────────────────────────────────────────
const BASE_TRANSFORMS = [
  // ── DOMAINE ────────────────────────────────────────────────────────────
  {
    id: "dns_records", name: "Enregistrements DNS", inputTypes: ["domain"],
    async run(e) {
      if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
      const host = e.value; const entities = []; const links = [];
      const add = (type, value, relation, label) => { if (value) { entities.push({ type, value: String(value), label }); links.push({ to: { type, value: String(value) }, relation }); } };
      for (const ip of await dns.resolve4(host).catch(() => [])) add("ip", ip, "A");
      for (const ip of await dns.resolve6(host).catch(() => [])) add("ip", ip, "AAAA");
      for (const mx of await dns.resolveMx(host).catch(() => [])) add("domain", mx.exchange, "MX");
      for (const ns of await dns.resolveNs(host).catch(() => [])) add("domain", ns, "NS");
      const txt = (await dns.resolveTxt(host).catch(() => [])).map((a) => a.join(""));
      return { entities, links, props: { txt } };
    },
  },
  {
    id: "crtsh_subdomains", name: "Sous-domaines (crt.sh)", inputTypes: ["domain"],
    async run(e) {
      const r = await jget(`https://crt.sh/?q=%25.${encodeURIComponent(e.value)}&output=json`, { timeout: 30000 });
      const subs = new Set();
      for (const row of r.json || []) String(row.name_value || "").split("\n").forEach((h) => { h = h.trim().toLowerCase().replace(/^\*\./, ""); if (h.endsWith(e.value.toLowerCase())) subs.add(h); });
      const entities = [...subs].slice(0, 200).map((v) => ({ type: "domain", value: v }));
      return { entities, links: entities.map((x) => ({ to: { type: "domain", value: x.value }, relation: "sous-domaine" })) };
    },
  },
  {
    id: "rdap_whois", name: "WHOIS / RDAP", inputTypes: ["domain"],
    async run(e) {
      const r = await jget(`https://rdap.org/domain/${encodeURIComponent(e.value)}`, { timeout: 20000 });
      const d = r.json || {};
      const events = Object.fromEntries((d.events || []).map((ev) => [ev.eventAction, ev.eventDate]));
      const registrar = (d.entities || []).find((x) => (x.roles || []).includes("registrar"));
      const props = { registrar: registrar?.vcardArray?.[1]?.find((f) => f[0] === "fn")?.[3] || null, created: events.registration || null, expires: events.expiration || null, status: d.status || [] };
      const entities = []; const links = [];
      for (const ns of d.nameservers || []) { const v = String(ns.ldhName || "").toLowerCase(); if (v) { entities.push({ type: "domain", value: v }); links.push({ to: { type: "domain", value: v }, relation: "NS" }); } }
      return { entities, links, props };
    },
  },
  {
    id: "domain_to_emails", name: "E-mails d'entreprise (Hunter)", inputTypes: ["domain"], requiresKey: "hunter",
    async run(e, keys) {
      if (!keys.hunter) return { skipped: "clé Hunter.io requise" };
      const r = await jget(`https://api.hunter.io/v2/domain-search?domain=${encodeURIComponent(e.value)}&api_key=${keys.hunter}`);
      const emails = (r.json?.data?.emails || []).map((x) => x.value).filter(Boolean);
      const entities = emails.map((v) => ({ type: "email", value: v }));
      return { entities, links: entities.map((x) => ({ to: { type: "email", value: x.value }, relation: "e-mail" })) };
    },
  },

  // ── IP ───────────────────────────────────────────────────────────────
  {
    id: "ip_geo", name: "Géolocalisation IP", inputTypes: ["ip"],
    async run(e) {
      const r = await jget(`https://ipwho.is/${encodeURIComponent(e.value)}`);
      const d = r.json || {};
      const props = { pays: d.country, ville: d.city, asn: d.connection?.asn, org: d.connection?.org || d.connection?.isp };
      const entities = []; const links = [];
      if (d.connection?.asn) { const v = `AS${d.connection.asn}`; entities.push({ type: "asn", value: v, label: d.connection.org }); links.push({ to: { type: "asn", value: v }, relation: "ASN" }); }
      return { entities, links, props };
    },
  },
  {
    id: "ip_reverse", name: "Reverse DNS", inputTypes: ["ip"],
    async run(e) {
      if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
      const names = await dns.reverse(e.value).catch(() => []);
      const entities = names.map((v) => ({ type: "domain", value: v.toLowerCase() }));
      return { entities, links: entities.map((x) => ({ to: { type: "domain", value: x.value }, relation: "PTR" })) };
    },
  },
  {
    id: "ip_internetdb", name: "Ports & CVE (Shodan InternetDB, gratuit)", inputTypes: ["ip"],
    async run(e) {
      const r = await jget(`https://internetdb.shodan.io/${encodeURIComponent(e.value)}`);
      const d = r.json || {};
      return { props: { ports: d.ports || [], cpes: d.cpes || [], hostnames: d.hostnames || [], vulns: d.vulns || [], tags: d.tags || [] } };
    },
  },
  {
    id: "ip_shodan", name: "Shodan (complet)", inputTypes: ["ip"], requiresKey: "shodan",
    async run(e, keys) {
      if (!keys.shodan) return { skipped: "clé Shodan requise" };
      const r = await jget(`https://api.shodan.io/shodan/host/${encodeURIComponent(e.value)}?key=${keys.shodan}`);
      const d = r.json || {};
      return { props: { org: d.org, os: d.os, ports: d.ports, hostnames: d.hostnames, vulns: d.vulns ? Object.keys(d.vulns) : [] } };
    },
  },

  // ── EMAIL ──────────────────────────────────────────────────────────────
  {
    id: "email_breaches", name: "Fuites (HIBP)", inputTypes: ["email"], requiresKey: "hibp",
    async run(e, keys) {
      if (!keys.hibp) return { skipped: "clé HIBP requise" };
      const r = await jget(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(e.value)}?truncateResponse=false`, { headers: { "hibp-api-key": keys.hibp } });
      if (r.status === 404) return { props: { breaches: 0 } };
      const list = r.json || [];
      const entities = list.map((b) => ({ type: "breach", value: b.Name, label: b.Title, props: { date: b.BreachDate, count: b.PwnCount } }));
      return { entities, links: entities.map((x) => ({ to: { type: "breach", value: x.value }, relation: "compromis dans" })), props: { breaches: list.length } };
    },
  },
  {
    id: "email_pivot", name: "Domaine & pseudo de l'e-mail", inputTypes: ["email"],
    async run(e) {
      const [user, dom] = e.value.split("@");
      const entities = []; const links = [];
      if (dom) { entities.push({ type: "domain", value: dom.toLowerCase() }); links.push({ to: { type: "domain", value: dom.toLowerCase() }, relation: "domaine" }); }
      if (user) { entities.push({ type: "username", value: user }); links.push({ to: { type: "username", value: user }, relation: "pseudo probable" }); }
      const md5 = null; // gravatar via hash nécessiterait crypto ; on reste simple
      return { entities, links };
    },
  },

  // ── USERNAME (présence multi-sites) ──────────────────────────────────────
  {
    id: "username_presence", name: "Présence sur les réseaux", inputTypes: ["username"],
    async run(e) {
      if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)");
      const u = encodeURIComponent(e.value);
      const sites = [
        ["GitHub", `https://github.com/${u}`], ["GitLab", `https://gitlab.com/${u}`],
        ["X/Twitter", `https://x.com/${u}`], ["Instagram", `https://www.instagram.com/${u}/`],
        ["Reddit", `https://www.reddit.com/user/${u}`], ["TikTok", `https://www.tiktok.com/@${u}`],
        ["Twitch", `https://www.twitch.tv/${u}`], ["Keybase", `https://keybase.io/${u}`],
        ["Telegram", `https://t.me/${u}`], ["Mastodon(.social)", `https://mastodon.social/@${u}`],
      ];
      const entities = []; const links = [];
      for (const [name, url] of sites) {
        try {
          const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 8000);
          const res = await fetch(url, { method: "GET", redirect: "manual", headers: { "User-Agent": UA }, signal: ctrl.signal }).catch(() => null);
          clearTimeout(t);
          if (res && (res.status === 200)) { entities.push({ type: "url", value: url, label: `${name} : ${e.value}` }); links.push({ to: { type: "url", value: url }, relation: name }); }
          await sleep(80);
        } catch { /* ignore */ }
      }
      return { entities, links, props: { checked: sites.length, found: entities.length } };
    },
  },

  // ── URL ──────────────────────────────────────────────────────────────
  {
    id: "url_to_domain", name: "Domaine de l'URL", inputTypes: ["url"],
    async run(e) {
      const d = domainOf(e.value);
      if (!d) return {};
      return { entities: [{ type: "domain", value: d.toLowerCase() }], links: [{ to: { type: "domain", value: d.toLowerCase() }, relation: "hébergé sur" }] };
    },
  },

  // ── HASH ───────────────────────────────────────────────────────────────
  {
    id: "hash_vt", name: "Réputation (VirusTotal)", inputTypes: ["hash"], requiresKey: "vt",
    async run(e, keys) {
      if (!keys.vt) return { skipped: "clé VirusTotal requise" };
      const r = await jget(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(e.value)}`, { headers: { "x-apikey": keys.vt } });
      const st = r.json?.data?.attributes?.last_analysis_stats || {};
      return { props: { malicious: st.malicious || 0, suspicious: st.suspicious || 0, undetected: st.undetected || 0 } };
    },
  },
];

// Registre complet = transforms natifs + transforms basés sur des outils externes.
export const TRANSFORMS = [...BASE_TRANSFORMS, ...[...CLI_TRANSFORMS, ...PEOPLE_TRANSFORMS].map(noOptionValue), ...FINANCE_TRANSFORMS, ...WEB_TRANSFORMS];

// Ces transforms passent la valeur à un outil en ligne de commande, qui lirait « -x » comme une option.
function noOptionValue(t) {
  return { ...t, run: async (e, keys) => {
    if (String(e.value).trim().startsWith("-")) throw new Error("La valeur ne peut pas commencer par un tiret");
    return t.run(e, keys);
  } };
}

export function transformsFor(type) {
  return TRANSFORMS.filter((t) => t.inputTypes.includes(type)).map((t) => ({ id: t.id, name: t.name, requiresKey: t.requiresKey || null }));
}

export function getTransform(id) {
  return TRANSFORMS.find((t) => t.id === id) || null;
}
