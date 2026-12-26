// Configuration centralisée de PePe (lue depuis l'environnement).
import { assertJwtSecret } from "./check-secrets.js";
const bool = (v, d = false) => (v == null ? d : /^(1|true|yes|on)$/i.test(String(v)));

export const env = {
  NODE_ENV: process.env.NODE_ENV || "production",
  PORT: parseInt(process.env.PORT || "7000", 10),
  ORG_NAME: process.env.ORG_NAME || "PePe",

  JWT_SECRET: process.env.JWT_SECRET || (process.env.NODE_ENV === "development" ? "dev-secret" : ""),
  TRUST_PROXY: bool(process.env.TRUST_PROXY, false),

  SEED_ADMIN_EMAIL: process.env.SEED_ADMIN_EMAIL || "admin@pepe.local",
  SEED_ADMIN_PASSWORD: process.env.SEED_ADMIN_PASSWORD || (process.env.NODE_ENV === "development" ? "admin123" : ""),

  // Autorise les appels réseau sortants (mode air-gapped => false).
  ALLOW_EGRESS: bool(process.env.PEPE_ALLOW_EGRESS, true),

  // Répertoire de stockage des pièces jointes (volume monté).
  DATA_DIR: process.env.DATA_DIR || "/data",


  // Clés API par défaut (repli si non renseignées dans l'interface).
  SHODAN_API_KEY: process.env.SHODAN_API_KEY || "",
  HUNTER_API_KEY: process.env.HUNTER_API_KEY || "",
  HIBP_API_KEY: process.env.HIBP_API_KEY || "",
  GITHUB_TOKEN: process.env.GITHUB_TOKEN || "",
  VT_API_KEY: process.env.VT_API_KEY || "",
};

assertJwtSecret(env.JWT_SECRET);
