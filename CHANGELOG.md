# Changements

## Non publié

- README refait : visite guidée en images, schéma, cas d'usage, API, questions fréquentes et glossaire.

## 2.3.0

- PePe a son propre dépôt, avec ses scripts : ils ne demandent plus le nom de l'application.
- `./install.sh --https` met en place le HTTPS avec un domaine, et `ADMIN_EMAIL` choisit l'identifiant du premier compte.
- Le README décrit l'installation, l'usage et chaque variable du `.env`.

## 2.2.0

- Politique de contenu (CSP) et HSTS.
- Un nom de domaine qui change d'adresse pendant la requête ne mène plus au réseau interne.
- `backup.sh` chiffre les archives quand `BACKUP_KEY_FILE` est renseigné.

## 2.0.0

- Interface refaite, en clair, en sombre et sur mobile.
- Nouvelle carte, outils externes réparés.
- Scripts `install.sh`, `backup.sh`, `restore.sh` et `update.sh`.
- Images en Node.js 24.
