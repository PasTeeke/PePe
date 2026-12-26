#!/bin/sh
set -e

echo "[pepe] Attente de la base et application du schéma…"
n=0
until npx prisma db push --skip-generate; do
  n=$((n + 1))
  if [ "$n" -ge 10 ]; then echo "[pepe] base injoignable ou schéma refusé, abandon."; exit 1; fi
  echo "[pepe] base pas encore prête, nouvelle tentative dans 3 s…"
  sleep 3
done

echo "[pepe] Seed du compte admin…"
node prisma/seed.js

echo "[pepe] Démarrage du serveur."
exec node src/index.js
