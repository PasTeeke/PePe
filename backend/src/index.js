import express from "express";
import "./async-routes.js";
import rateLimit from "express-rate-limit";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { env } from "./env.js";
import api from "./routes/api.js";
import { startScheduler } from "./watch.js";

const app = express();
if (env.TRUST_PROXY) app.set("trust proxy", 1);
app.use(express.json({ limit: "30mb" })); // base64 EXIF/QR + pièces jointes

const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'";
app.use((_req, res, next) => { res.set({ "Content-Security-Policy": CSP, "Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "same-origin" }); next(); });

// Limite les tentatives de connexion par adresse IP.
app.use("/api/auth/login", rateLimit({ windowMs: 15 * 60 * 1000, max: 10, standardHeaders: true, legacyHeaders: false,
  message: { error: "Trop de tentatives de connexion, réessayez plus tard." } }));
app.get("/api/health", (_req, res) => res.json({ ok: true }));
app.use("/api", api);

const pub = join(dirname(fileURLToPath(import.meta.url)), "..", "public");
app.use(express.static(pub));
app.get("*", (_req, res) => res.sendFile(join(pub, "index.html")));

app.use((err, _req, res, _next) => { console.error(err); res.status(500).json({ error: "Erreur serveur" }); });

app.listen(env.PORT, () => { console.log(`PePe (${env.NODE_ENV}) → http://localhost:${env.PORT}`); startScheduler(); });
