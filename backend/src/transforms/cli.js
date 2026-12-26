// Transforms qui s'appuient sur des OUTILS OSINT existants (spawn de sous-processus),
// plutôt que de recoder des vérifications fragiles. Chaque outil est best-effort :
// s'il est absent de l'image, le transform le signale au lieu de planter.
import { spawn } from "node:child_process";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { env } from "../env.js";

class ToolUnavailable extends Error {}

function runCmd(cmd, args, { timeout = 180000 } = {}) {
  return new Promise((resolve, reject) => {
    let stdout = "", stderr = "";
    let child;
    try { child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] }); }
    catch { return reject(new ToolUnavailable(`${cmd} indisponible`)); }
    const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error(`${cmd} : délai dépassé`)); }, timeout);
    child.on("error", (e) => { clearTimeout(timer); if (e.code === "ENOENT") reject(new ToolUnavailable(`${cmd} n'est pas installé`)); else reject(e); });
    child.stdout.on("data", (d) => { stdout += d; if (stdout.length > 5e6) child.kill("SIGKILL"); });
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

const egressGuard = () => { if (!env.ALLOW_EGRESS) throw new Error("Accès réseau désactivé (mode air-gapped)"); };

export const CLI_TRANSFORMS = [
  // ── PSEUDO → comptes (Maigret : large + extraction d'infos) ───────────────
  {
    id: "maigret", name: "Comptes & infos (Maigret, 500+ sites)", inputTypes: ["username", "person"], tool: "maigret",
    async run(e) {
      egressGuard();
      const dir = await mkdtemp(join(tmpdir(), "maigret-"));
      try {
        await runCmd("maigret", [e.value, "--json", "simple", "--folderoutput", dir, "--no-progressbar", "--timeout", "12", "--retries", "0"], { timeout: 300000 });
        const files = await readdir(dir).catch(() => []);
        const jf = files.find((f) => f.endsWith(".json"));
        if (!jf) return { entities: [], links: [], props: { note: "Maigret n'a rien renvoyé" } };
        let data = {}; try { data = JSON.parse(await readFile(join(dir, jf), "utf8")); } catch { data = {}; }
        const entities = []; const links = [];
        const extraIds = { emails: new Set(), usernames: new Set(), names: new Set() };
        for (const [site, info] of Object.entries(data)) {
          const status = info?.status?.status || info?.status;
          const found = String(status).toLowerCase().includes("claim") || info?.status?.is_found;
          const url = info?.url_user || info?.url;
          if (found && url) {
            entities.push({ type: "url", value: url, label: `${site} : ${e.value}` });
            links.push({ to: { type: "url", value: url }, relation: site });
          }
          const ids = info?.status?.ids || info?.ids || {};
          for (const [k, arr] of Object.entries(ids)) {
            for (const val of [].concat(arr)) {
              if (/email/i.test(k) && /@/.test(val)) extraIds.emails.add(String(val).toLowerCase());
              else if (/username|login|nick/i.test(k)) extraIds.usernames.add(String(val));
              else if (/name|fullname/i.test(k)) extraIds.names.add(String(val));
            }
          }
        }
        for (const em of extraIds.emails) { entities.push({ type: "email", value: em }); links.push({ to: { type: "email", value: em }, relation: "e-mail découvert" }); }
        for (const nm of extraIds.names) { entities.push({ type: "person", value: nm }); links.push({ to: { type: "person", value: nm }, relation: "nom découvert" }); }
        return { entities, links, props: { comptes: entities.filter((x) => x.type === "url").length } };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    },
  },

  // ── PSEUDO → comptes (Sherlock : découverte très large, rapide) ───────────
  {
    id: "sherlock", name: "Comptes (Sherlock, 400+ sites)", inputTypes: ["username", "person"], tool: "sherlock",
    async run(e) {
      egressGuard();
      const { stdout } = await runCmd("sherlock", [e.value, "--print-found", "--no-color", "--timeout", "12"], { timeout: 300000 });
      const urls = [...new Set((stdout.match(/https?:\/\/[^\s]+/g) || []).map((u) => u.trim()))];
      const entities = urls.slice(0, 200).map((u) => ({ type: "url", value: u, label: (() => { try { return new URL(u).hostname; } catch { return u; } })() }));
      return { entities, links: entities.map((x) => ({ to: { type: "url", value: x.value }, relation: "compte" })), props: { comptes: entities.length } };
    },
  },

  // ── EMAIL → services où l'e-mail est inscrit (holehe) ─────────────────────
  {
    id: "holehe", name: "Comptes liés à l'e-mail (holehe)", inputTypes: ["email"], tool: "holehe",
    async run(e) {
      egressGuard();
      const { stdout } = await runCmd("holehe", [e.value, "--only-used", "--no-color"], { timeout: 240000 });
      const services = [...new Set((stdout.match(/\[\+\]\s*([^\s]+)/g) || []).map((l) => l.replace(/\[\+\]\s*/, "").trim()).filter(Boolean))];
      const entities = services.slice(0, 100).map((s) => ({ type: "account", value: `${s}:${e.value}`, label: `${s} (inscrit)` }));
      return { entities, links: entities.map((x) => ({ to: { type: "account", value: x.value }, relation: "inscrit sur" })), props: { services: services.length } };
    },
  },

  // ── DOMAINE → e-mails + hôtes (theHarvester, multi-sources) ───────────────
  {
    id: "theharvester", name: "E-mails & hôtes (theHarvester)", inputTypes: ["domain"], tool: "theHarvester",
    async run(e) {
      egressGuard();
      const dir = await mkdtemp(join(tmpdir(), "harv-"));
      const base = join(dir, "out");
      try {
        await runCmd("theHarvester", ["-d", e.value, "-b", "crtsh,duckduckgo,bing,otx,hackertarget,rapiddns,threatminer", "-f", base], { timeout: 300000 });
        const files = await readdir(dir).catch(() => []);
        const jf = files.find((f) => f.endsWith(".json"));
        let data = {}; if (jf) { try { data = JSON.parse(await readFile(join(dir, jf), "utf8")); } catch { data = {}; } }
        const emails = [...new Set(data.emails || [])].slice(0, 200);
        const hosts = [...new Set(data.hosts || [])].map((h) => String(h).split(":")[0]).slice(0, 300);
        const ips = [...new Set(data.ips || [])].slice(0, 100);
        const entities = []; const links = [];
        for (const m of emails) { entities.push({ type: "email", value: m }); links.push({ to: { type: "email", value: m }, relation: "e-mail" }); }
        for (const h of hosts) { entities.push({ type: "domain", value: String(h).toLowerCase() }); links.push({ to: { type: "domain", value: String(h).toLowerCase() }, relation: "hôte" }); }
        for (const ip of ips) { entities.push({ type: "ip", value: ip }); links.push({ to: { type: "ip", value: ip }, relation: "IP" }); }
        return { entities, links, props: { emails: emails.length, hosts: hosts.length } };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    },
  },

  // ── Recherche d'image inversée (liens prêts à cliquer) ────────────────────
  {
    id: "reverse_image", name: "Recherche d'image inversée", inputTypes: ["image", "url"],
    async run(e) {
      const u = encodeURIComponent(e.value);
      const engines = [
        ["Google Lens", `https://lens.google.com/uploadbyurl?url=${u}`],
        ["Yandex", `https://yandex.com/images/search?rpt=imageview&url=${u}`],
        ["Bing", `https://www.bing.com/images/search?q=imgurl:${u}&view=detailv2&iss=sbi`],
        ["TinEye", `https://tineye.com/search?url=${u}`],
      ];
      const entities = engines.map(([name, url]) => ({ type: "url", value: url, label: `Reverse : ${name}` }));
      return { entities, links: entities.map((x) => ({ to: { type: "url", value: x.value }, relation: "recherche inversée" })) };
    },
  },

  // ── TÉLÉPHONE → infos (PhoneInfoga, CLI) ─────────────────────────────────
  {
    id: "phoneinfoga", name: "Analyse de numéro (PhoneInfoga)", inputTypes: ["phone"], tool: "phoneinfoga",
    async run(e) {
      egressGuard();
      const { stdout } = await runCmd("phoneinfoga", ["scan", "-n", e.value], { timeout: 120000 });
      const grab = (re) => { const m = stdout.match(re); return m ? m[1].trim() : null; };
      return { props: {
        pays: grab(/Country:\s*(.+)/i), operateur: grab(/Carrier:\s*(.+)/i),
        type: grab(/Line type:\s*(.+)/i), local: grab(/Local:\s*(.+)/i), international: grab(/International:\s*(.+)/i),
      } };
    },
  },

  // ── DARKWEB → moteurs .onion (OnionSearch, CLI) ──────────────────────────
  {
    id: "onionsearch", name: "Recherche darkweb (OnionSearch)", inputTypes: ["keyword", "person", "domain", "email"], tool: "onionsearch",
    async run(e) {
      egressGuard();
      const dir = await mkdtemp(join(tmpdir(), "onion-"));
      const out = join(dir, "res.txt");
      try {
        await runCmd("onionsearch", [e.value, "--output", out, "--limit", "1", "--engines", "ahmia", "darksearchio"], { timeout: 180000 });
        let txt = ""; try { txt = await readFile(out, "utf8"); } catch {}
        const onions = [...new Set((txt.match(/[a-z2-7]{16,56}\.onion/g) || []))].slice(0, 40);
        const entities = onions.map((o) => ({ type: "onion", value: o, label: o.slice(0, 18) + "…" }));
        return { entities, links: entities.map((x) => ({ to: { type: "onion", value: x.value }, relation: "résultat darkweb" })), props: { resultats: onions.length } };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    },
  },

  // ── DOMAINE → typosquatting enregistré (dnstwist) ────────────────────────
  {
    id: "dnstwist", name: "Typosquatting enregistré (dnstwist)", inputTypes: ["domain"], tool: "dnstwist",
    async run(e) {
      egressGuard();
      const { stdout } = await runCmd("dnstwist", ["--format", "json", "-r", e.value], { timeout: 240000 });
      let rows = []; try { rows = JSON.parse(stdout); } catch { rows = []; }
      const entities = []; const links = [];
      for (const r of rows.slice(0, 60)) {
        const d = (r.domain || "").toLowerCase(); if (!d || d === e.value.toLowerCase()) continue;
        entities.push({ type: "domain", value: d, label: `${d} (${r.fuzzer || "variante"})`, props: { fuzzer: r.fuzzer, dns_a: r.dns_a, dns_mx: r.dns_mx } });
        links.push({ to: { type: "domain", value: d }, relation: "typosquat" });
      }
      return { entities, links, props: { variantes_enregistrees: entities.length } };
    },
  },

  // ── DOMAINE → énumération DNS complète (dnsrecon) ─────────────────────────
  {
    id: "dnsrecon", name: "Énumération DNS (dnsrecon)", inputTypes: ["domain"], tool: "dnsrecon",
    async run(e) {
      egressGuard();
      const dir = await mkdtemp(join(tmpdir(), "dnsr-"));
      const out = join(dir, "r.json");
      try {
        await runCmd("dnsrecon", ["-d", e.value, "-j", out], { timeout: 180000 });
        let rows = []; try { rows = JSON.parse(await readFile(out, "utf8")); } catch {}
        const entities = []; const links = [];
        for (const r of rows) {
          if (r.type === "A" || r.type === "AAAA") { if (r.address) { entities.push({ type: "ip", value: r.address }); links.push({ to: { type: "ip", value: r.address }, relation: r.type }); } if (r.name) { entities.push({ type: "domain", value: r.name.toLowerCase() }); links.push({ to: { type: "domain", value: r.name.toLowerCase() }, relation: "hôte" }); } }
          else if (r.type === "MX" && r.exchange) { entities.push({ type: "domain", value: r.exchange.toLowerCase() }); links.push({ to: { type: "domain", value: r.exchange.toLowerCase() }, relation: "MX" }); }
          else if (r.type === "NS" && r.target) { entities.push({ type: "domain", value: r.target.toLowerCase() }); links.push({ to: { type: "domain", value: r.target.toLowerCase() }, relation: "NS" }); }
        }
        return { entities: entities.slice(0, 100), links: links.slice(0, 100), props: { enregistrements: rows.length } };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    },
  },

  // ── TÉLÉPHONE → comptes liés (ignorant, comme holehe pour les numéros) ────
  {
    id: "ignorant", name: "Comptes liés au numéro (ignorant)", inputTypes: ["phone"], tool: "ignorant",
    async run(e) {
      egressGuard();
      // ignorant attend : <indicatif> <numéro>. On sépare depuis un format E.164.
      let raw = String(e.value).replace(/[\s.()-]/g, "");
      let cc = "", num = "";
      const m = raw.match(/^\+(\d{1,3})(\d{6,})$/);
      if (m) { // essaie 2 chiffres d'indicatif par défaut (couvre la plupart)
        const two = raw.slice(1, 3); cc = two; num = raw.slice(3);
      } else if (/\s/.test(String(e.value))) { [cc, num] = String(e.value).trim().split(/\s+/); }
      if (!cc || !num) return { skipped: "format attendu : +33612345678 ou « 33 612345678 »" };
      const { stdout } = await runCmd("ignorant", [cc, num], { timeout: 120000 });
      const services = [...new Set((stdout.match(/\[\+\]\s*([^\s]+)/g) || []).map((l) => l.replace(/\[\+\]\s*/, "").trim()))];
      const entities = services.map((s) => ({ type: "account", value: `${s}:${e.value}`, label: `${s} (numéro utilisé)` }));
      return { entities, links: entities.map((x) => ({ to: { type: "account", value: x.value }, relation: "numéro inscrit" })), props: { services: services.length } };
    },
  },

  // ── DOMAINE/URL → détection de WAF (wafw00f) ─────────────────────────────
  {
    id: "wafw00f", name: "Détection de WAF (wafw00f)", inputTypes: ["domain", "url"], tool: "wafw00f",
    async run(e) {
      egressGuard();
      const target = e.type === "url" ? e.value : `https://${e.value}`;
      const dir = await mkdtemp(join(tmpdir(), "waf-"));
      const out = join(dir, "w.json");
      try {
        await runCmd("wafw00f", [target, "-f", "json", "-o", out], { timeout: 90000 });
        let rows = []; try { rows = JSON.parse(await readFile(out, "utf8")); } catch {}
        const r = rows[0] || {};
        return { props: { waf_detecte: r.detected || false, produit: r.firewall || null, editeur: r.manufacturer || null } };
      } finally { await rm(dir, { recursive: true, force: true }).catch(() => {}); }
    },
  },
];
