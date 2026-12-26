// Transforms "finance & divers" — sources 100% gratuites et fiables.
// Entreprises FR (Recherche d'entreprises + VIES TVA), crypto (Blockchain.info,
// Blockstream, Etherscan sans clé en best-effort), sanctions (OpenSanctions),
// téléphone (format via API publique), avions (OpenSky).
import { env } from "../env.js";

const UA = "PePe-OSINT/1.0";
async function jget(url, { headers = {}, timeout = 20000 } = {}) {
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

export const FINANCE_TRANSFORMS = [
  // ── ENTREPRISES FRANCE ─────────────────────────────────────────────────
  // Nom d'entreprise -> SIREN, dirigeants, adresse (API Recherche d'entreprises, gratuite, sans clé).
  {
    id: "fr_company_search", name: "Entreprise FR → SIREN, dirigeants (annuaire)", inputTypes: ["company", "org", "person"],
    async run(e) {
      const r = await jget(`https://recherche-entreprises.api.gouv.fr/search?q=${encodeURIComponent(e.value)}&per_page=5`);
      const results = r.json?.results || [];
      const entities = []; const links = [];
      for (const c of results.slice(0, 5)) {
        const siren = c.siren; const nom = c.nom_complet || c.nom_raison_sociale || siren;
        if (siren) {
          entities.push({ type: "company", value: siren, label: nom, props: { nom, siren, naf: c.activite_principale, adresse: c.siege?.adresse, effectif: c.tranche_effectif_salarie, creation: c.date_creation } });
          links.push({ to: { type: "company", value: siren }, relation: "entreprise" });
          for (const d of c.dirigeants || []) {
            const who = [d.prenoms, d.nom].filter(Boolean).join(" ") || d.denomination;
            if (who) { entities.push({ type: "person", value: who, label: who, props: { qualite: d.qualite } }); links.push({ to: { type: "person", value: who }, relation: "dirigeant" }); }
          }
        }
      }
      return { entities, links, props: { trouvees: results.length } };
    },
  },
  // SIREN/SIRET -> détails complets + établissements.
  {
    id: "fr_company_detail", name: "Détails entreprise (SIREN)", inputTypes: ["company"],
    async run(e) {
      const siren = String(e.value).replace(/\D/g, "").slice(0, 9);
      const r = await jget(`https://recherche-entreprises.api.gouv.fr/search?q=${siren}`);
      const c = (r.json?.results || [])[0] || {};
      const dirigeants = (c.dirigeants || []).map((d) => [d.prenoms, d.nom].filter(Boolean).join(" ") || d.denomination).filter(Boolean);
      return { props: { nom: c.nom_complet, naf: c.activite_principale, adresse: c.siege?.adresse, dirigeants, etablissements: c.nombre_etablissements, creation: c.date_creation, categorie: c.categorie_entreprise } };
    },
  },
  // Numéro de TVA intracommunautaire -> validité + raison sociale (VIES, UE, gratuit).
  {
    id: "vat_vies", name: "TVA intracommunautaire (VIES)", inputTypes: ["vat"],
    async run(e) {
      const v = String(e.value).replace(/\s/g, "").toUpperCase();
      const cc = v.slice(0, 2), num = v.slice(2);
      const r = await jget(`https://ec.europa.eu/taxation_customs/vies/rest-api/ms/${cc}/vat/${num}`);
      const d = r.json || {};
      const entities = []; const links = [];
      if (d.name && d.name !== "---") { entities.push({ type: "company", value: d.name, label: d.name }); links.push({ to: { type: "company", value: d.name }, relation: "titulaire TVA" }); }
      return { entities, links, props: { valide: d.isValid, nom: d.name, adresse: d.address, pays: cc } };
    },
  },

  // ── SANCTIONS / CONFORMITÉ ──────────────────────────────────────────────
  // Nom (personne ou entité) -> correspondances dans les listes de sanctions (OpenSanctions, gratuit).
  {
    id: "sanctions_check", name: "Vérification sanctions (OpenSanctions)", inputTypes: ["person", "company", "org"],
    async run(e) {
      const r = await jget(`https://api.opensanctions.org/search/default?q=${encodeURIComponent(e.value)}&limit=8`);
      const results = r.json?.results || [];
      const entities = []; const links = [];
      for (const s of results.slice(0, 8)) {
        const label = s.caption || s.id;
        entities.push({ type: "sanction", value: s.id, label, props: { nom: label, schema: s.schema, datasets: s.datasets, pays: s.properties?.country, topics: s.properties?.topics } });
        links.push({ to: { type: "sanction", value: s.id }, relation: "correspondance sanction" });
      }
      return { entities, links, props: { correspondances: results.length, note: results.length ? "⚠ Vérifier manuellement (homonymes possibles)" : "Aucune correspondance" } };
    },
  },

  // ── CRYPTO / BLOCKCHAIN ─────────────────────────────────────────────────
  // Adresse Bitcoin -> solde + nb transactions (Blockchain.info, gratuit).
  {
    id: "btc_address", name: "Adresse Bitcoin → solde & transactions", inputTypes: ["wallet", "btc"],
    async run(e) {
      const a = String(e.value).trim();
      const r = await jget(`https://blockchain.info/rawaddr/${encodeURIComponent(a)}?limit=10`);
      const d = r.json || {};
      if (!d.address) return { props: { note: "Adresse BTC introuvable ou format non BTC" } };
      const entities = []; const links = [];
      const counterparties = new Set();
      for (const tx of d.txs || []) {
        for (const out of tx.out || []) if (out.addr && out.addr !== a) counterparties.add(out.addr);
      }
      for (const cp of [...counterparties].slice(0, 15)) { entities.push({ type: "wallet", value: cp, label: cp.slice(0, 10) + "…" }); links.push({ to: { type: "wallet", value: cp }, relation: "transaction" }); }
      return { entities, links, props: { solde_BTC: (d.final_balance || 0) / 1e8, total_recu_BTC: (d.total_received || 0) / 1e8, nb_tx: d.n_tx } };
    },
  },
  // Adresse Ethereum -> solde (Etherscan, clé gratuite optionnelle ; sinon Blockscout public).
  {
    id: "eth_address", name: "Adresse Ethereum → solde", inputTypes: ["wallet", "eth"],
    async run(e) {
      const a = String(e.value).trim();
      const r = await jget(`https://eth.blockscout.com/api/v2/addresses/${encodeURIComponent(a)}`);
      const d = r.json || {};
      const bal = d.coin_balance ? Number(d.coin_balance) / 1e18 : null;
      return { props: { solde_ETH: bal, is_contract: d.is_contract || false, nom: d.name || null } };
    },
  },

  // ── TÉLÉPHONE ───────────────────────────────────────────────────────────
  // Numéro -> pays, opérateur, type (API publique gratuite).
  {
    id: "phone_lookup", name: "Numéro → pays & opérateur", inputTypes: ["phone"],
    async run(e) {
      // numverify-like gratuit sans clé : on utilise l'API publique de "phone-validation" via un service ouvert.
      const num = String(e.value).replace(/[^\d+]/g, "");
      const r = await jget(`https://api.veriphone.io/v2/verify?phone=${encodeURIComponent(num)}`).catch(() => ({ json: null }));
      const d = r.json || {};
      if (!d.phone_type && !d.country) return { props: { note: "Lookup indisponible (clé requise selon le service). Format conservé.", numero: num } };
      return { props: { pays: d.country, indicatif: d.country_prefix, operateur: d.carrier, type: d.phone_type, valide: d.phone_valid } };
    },
  },

  // ── AVIATION ────────────────────────────────────────────────────────────
  // Immatriculation ou ICAO24 -> état de vol courant (OpenSky, gratuit).
  {
    id: "aircraft_state", name: "Avion (ICAO24) → position/vol", inputTypes: ["aircraft"],
    async run(e) {
      const icao = String(e.value).toLowerCase().replace(/[^0-9a-f]/g, "");
      const r = await jget(`https://opensky-network.org/api/states/all?icao24=${encodeURIComponent(icao)}`);
      const st = (r.json?.states || [])[0];
      if (!st) return { props: { note: "Aucun état de vol courant pour cet ICAO24 (l'avion n'émet peut-être pas actuellement)" } };
      return { props: { indicatif: st[1]?.trim(), pays_origine: st[2], longitude: st[5], latitude: st[6], altitude_m: st[7], vitesse_ms: st[9], au_sol: st[8] } };
    },
  },
];
