# PePe

PePe sert à mener une enquête en sources ouvertes (OSINT) sur un graphe. Vous partez d'une information (domaine, e-mail, pseudo, adresse IP), vous lancez des recherches, et les résultats s'ajoutent à la carte, reliés à leur origine.

**À n'utiliser que dans un cadre permis.** Les résultats peuvent être des données personnelles : ayez une raison légale de les collecter et de les garder.

![Une enquête : un domaine, son adresse, une adresse e-mail et les comptes trouvés](docs/images/pepe-carte.jpg)

## Sommaire

- [Fonctions](#fonctions)
- [Cas d'usage](#cas-dusage)
- [Comment ça marche](#comment-ça-marche)
- [Installer](#installer)
- [Mener une enquête](#mener-une-enquête)
- [Ouvrir l'accès](#ouvrir-laccès)
- [Configurer](#configurer)
- [Visite guidée](#visite-guidée)
- [Compte](#compte)
- [Sauvegarder et restaurer](#sauvegarder-et-restaurer)
- [Mettre à jour](#mettre-à-jour)
- [Arrêter ou désinstaller](#arrêter-ou-désinstaller)
- [API](#api)
- [Dépannage](#dépannage)
- [Questions fréquentes](#questions-fréquentes)
- [Sécurité et limites](#sécurité-et-limites)
- [Commandes utiles](#commandes-utiles)
- [Contenu du dépôt](#contenu-du-dépôt)
- [Glossaire](#glossaire)
- [Travailler sur le code](#travailler-sur-le-code)
- [Licence](#licence)

## Fonctions

| Page | Contenu |
|---|---|
| Dossiers | Une enquête par dossier, sur une carte. Notes, pièces jointes, export JSON |
| Veille | Flux et pages surveillés, à verser dans un dossier |
| OSINT Framework | Annuaire de ressources, avec lancement direct de certaines recherches |
| OSINT4All | Second annuaire |
| Réglages | Clés API |

### Recherches par type d'information

| Depuis | Recherches |
|---|---|
| Domaine | DNS, sous-domaines (crt.sh, HackerTarget), WHOIS et RDAP, urlscan.io, Wayback Machine, theHarvester, PyMeta, dnstwist, dnsrecon, wafw00f. Avec clé : e-mails (Hunter) |
| Adresse IP | Position, DNS inverse, domaines voisins, réseau (BGPView), ports et CVE (Shodan InternetDB). Avec clé : Shodan |
| E-mail | Domaine et pseudo, comptes liés (holehe, socialscan), GHunt. Avec clé : fuites (Have I Been Pwned) |
| Pseudo ou personne | Maigret, Sherlock, Blackbird, socialscan, toutatis (Instagram) |
| Entreprise | Annuaire français (SIREN, dirigeants), TVA européenne (VIES), listes de sanctions |
| Téléphone | Pays et opérateur, PhoneInfoga, ignorant |
| Position ou adresse | Nominatim, lieux proches (OpenStreetMap) |
| Autres | Bitcoin, Ethereum, avion (ICAO24), image inversée, mot-clé sur Tor (OnionSearch). Avec clé : empreinte de fichier (VirusTotal) |

Outils à la carte : données EXIF et GPS d'une image, QR code, variantes d'e-mail, requêtes de moteur de recherche, extraction d'adresses, d'empreintes et de CVE depuis un texte.

GHunt et toutatis demandent une session de votre propre compte Google ou Instagram. Ces deux outils et PyMeta cassent souvent quand le site change.

## Cas d'usage

**Comprendre qui est derrière un domaine.** Ajoutez le domaine, lancez DNS, WHOIS, crt.sh, puis l'annuaire des entreprises sur le nom trouvé.

**Vérifier un expéditeur douteux.** Ajoutez l'adresse e-mail. Regardez l'âge du domaine et les comptes liés.

**Mesurer votre propre exposition.** Partez de votre domaine et de votre adresse professionnelle. Les comptes oubliés et les fuites ressortent vite.

**Suivre un sujet dans le temps.** Mettez une information sous surveillance. PePe refait la recherche toutes les 24 heures au départ, et montre ce qui est nouveau. L'intervalle va d'une heure à 30 jours.

**Vérifier une photo.** Lisez ses données EXIF, puis lancez une recherche d'image inversée.

## Comment ça marche

```mermaid
flowchart LR
  I[Une information] --> R[Recherche]
  R --> S[Site public ou outil en ligne de commande]
  S --> N[Nouvelles informations]
  N -->|reliées à leur origine| I
```

Une recherche prend une information d'un certain type et en rend d'autres. Un domaine donne des adresses IP, une adresse donne des ports, un e-mail donne un pseudo.

| Conteneur | Rôle | Port | Données |
|---|---|---|---|
| `pepe` | Interface, API, outils OSINT | 7000, sur la machine seulement | Volume `pepe_data` : pièces jointes |
| `pepe-db` | Base PostgreSQL 16 | aucun port publié | Volume `pepe_db` |

L'image se construit sur les processeurs x86-64 et ARM64.

### Ce qui sort de votre serveur

PePe interroge Internet seulement quand vous lancez une recherche, une enquête automatique ou une surveillance. La valeur cherchée part alors au service interrogé : par exemple un domaine vers `crt.sh`, un hash vers VirusTotal, un pseudo vers des centaines de sites avec Maigret ou Sherlock. `PEPE_ALLOW_EGRESS=false` coupe toutes les recherches.

Certaines recherches préviennent la cible par ricochet. wafw00f et PyMeta contactent directement le site. holehe et ignorant utilisent des formulaires d'inscription ou de mot de passe oublié de sites tiers.

## Installer

Il faut une machine Linux ou macOS avec Docker, son plugin `docker compose`, `git` et `openssl`. Sous Linux, si Docker manque : `curl -fsSL https://get.docker.com | sudo sh`. Prévoyez 2 Go de mémoire et 5 Go de disque : l'image pèse environ 3 Go et sa première construction est longue.

### Avec le script

```bash
git clone https://github.com/PasTeeke/PePe.git
cd PePe
ADMIN_EMAIL=vous@exemple.fr ./install.sh
```

Remplacez l'adresse par la vôtre : elle sert d'identifiant. Le script :

1. crée `.env` à partir de `.env.example` et y écrit des secrets tirés au hasard ;
2. construit l'image et démarre les conteneurs ;
3. attend que l'application réponde ;
4. affiche l'adresse, l'identifiant et le mot de passe.

L'interface est alors sur `http://localhost:7000`. Le mot de passe reste lisible dans `.env`, à la ligne `SEED_ADMIN_PASSWORD`. Relancer le script ne change pas un `.env` déjà présent.

### À la main

```bash
cp .env.example .env
chmod 600 .env
```

Remplissez dans `.env` :

- `JWT_SECRET` : le résultat de `openssl rand -hex 32` ;
- `POSTGRES_PASSWORD` : le résultat de `openssl rand -hex 24` ;
- `SEED_ADMIN_EMAIL` et `SEED_ADMIN_PASSWORD` : votre premier compte.

Puis démarrez :

```bash
docker compose up -d --build
```

La construction installe une quinzaine d'outils Python. Si l'un d'eux échoue, PePe démarre quand même et marque ses recherches « indisponible ».

## Mener une enquête

1. *Dossiers* : donnez un nom et cliquez sur « Créer ».
2. Choisissez un type, tapez la valeur, cliquez sur « Ajouter ».
3. Cliquez sur la carte de l'information : la colonne de droite montre ses détails et les recherches possibles. Chaque résultat s'ajoute, relié à son origine.
4. « Enquête auto » lance d'un coup toutes les recherches adaptées à l'information de départ.
5. Déplacez les cartes : leur place est gardée. « Ranger la carte » refait l'arbre et efface vos placements.
6. « Exporter » produit un fichier JSON du dossier.

Une information peut aussi être surveillée : PePe refait la recherche à intervalle régulier et signale ce qui est nouveau.

Vérifiez toujours un résultat automatique. Un pseudo trouvé sur un site n'est pas forcément la même personne.

## Ouvrir l'accès

Après l'installation, PePe ne répond que sur la machine elle-même. Trois façons de l'ouvrir :

### Tunnel SSH

Rien à changer sur le serveur. Depuis votre poste :

```bash
ssh -L 7000:127.0.0.1:7000 vous@serveur
```

Ouvrez ensuite `http://localhost:7000`.

### Réseau privé

Mettez l'adresse privée du serveur dans `BIND_IP` (fichier `.env`), puis lancez `docker compose up -d`. Le trafic passe en clair : gardez ce mode pour un réseau de confiance.

### Domaine en HTTPS

Faites pointer le domaine vers le serveur, ouvrez les ports 80 et 443, puis :

```bash
DOMAIN=pepe.exemple.fr ./install.sh --https
```

Caddy demande le certificat à Let's Encrypt et le renouvelle. Le port 7000 n'est plus publié. La commande marche aussi sur une installation locale déjà en place : les données restent. Elle enregistre le domaine dans `.env`, sous le nom `DOMAIN`.

Avec ce mode, toute commande Compose lancée à la main prend les deux fichiers :

```bash
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d
```

### Derrière un proxy que vous avez déjà

Proxy installé sur le serveur (nginx, HAProxy, Caddy) : gardez l'installation locale, envoyez le domaine vers `127.0.0.1:7000` et mettez `TRUST_PROXY=true` dans `.env`.

Proxy en conteneur : lancez `./install.sh --proxy`. PePe rejoint le réseau Docker `edge` sans publier de port. Raccordez votre proxy à ce réseau et envoyez le domaine vers `pepe:7000`. Avec Caddy :

```
pepe.exemple.fr {
    reverse_proxy pepe:7000
}
```

## Configurer

Tous les réglages de démarrage sont dans `.env`. Après un changement, lancez `docker compose up -d`. Ne publiez jamais ce fichier : il contient vos secrets, et `.gitignore` l'exclut de git. « Créé » veut dire qu'`install.sh` tire la valeur au hasard.

### À remplir

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `JWT_SECRET` | créé | Signe les connexions. 32 caractères au moins. Le changer déconnecte tout le monde |
| `POSTGRES_PASSWORD` | créé | Mot de passe de la base, en lettres et chiffres. À ne plus changer ensuite |
| `SEED_ADMIN_EMAIL` | `admin@pepe.local` | Identifiant du premier administrateur |
| `SEED_ADMIN_PASSWORD` | créé | Son mot de passe, lu au premier démarrage seulement |
| `ORG_NAME` | `PePe` | Nom affiché |

### Réseau

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `BIND_IP` | `127.0.0.1` | Adresse d'écoute. IP du réseau local, ou `0.0.0.0` pour toutes |
| `TRUST_PROXY` | `false` | `true` si un proxy est placé devant. Laissez `false` sinon : un client pourrait mentir sur son adresse IP |
| `DOMAIN` | vide | Domaine servi en HTTPS. Rempli par `./install.sh --https` |
| `PEPE_ALLOW_EGRESS` | `true` | `false` coupe les recherches, la veille et les surveillances en ligne |
| `ALLOW_PRIVATE_URLS` | `false` | `true` permet des sources de veille sur votre réseau interne |

### Clés API, toutes facultatives

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `SHODAN_API_KEY` | vide | [Shodan](https://account.shodan.io) : détail d'une IP |
| `HUNTER_API_KEY` | vide | [Hunter.io](https://hunter.io) : e-mails d'un domaine |
| `HIBP_API_KEY` | vide | [Have I Been Pwned](https://haveibeenpwned.com/API/Key) : fuites d'un e-mail |
| `VT_API_KEY` | vide | [VirusTotal](https://www.virustotal.com) : empreinte de fichier |
| `GITHUB_TOKEN` | vide | Quota plus large sur GitHub |
| `INSTAGRAM_SESSIONID` | vide | Cookie `sessionid` pour toutatis. Peut enfreindre les conditions d'Instagram |

### Technique

| Variable | Valeur de départ | Rôle |
|---|---|---|
| `POSTGRES_USER`, `POSTGRES_DB` | `pepe` | Noms techniques de la base. À laisser |

Les clés se saisissent aussi dans *Réglages*. Celle de l'écran passe devant.

### Bonnes pratiques

- Notez pourquoi vous ouvrez un dossier et ce que vous cherchez. Cela évite de collecter pour rien.
- Croisez deux sources avant d'écrire une conclusion.
- Gardez une copie datée d'une page importante, en pièce jointe.
- Fermez et supprimez le dossier quand la raison de le garder a disparu.

## Visite guidée

Les captures montrent des données fictives.

### Dossiers

![Liste des enquêtes](docs/images/pepe-dossiers.jpg)

Un dossier par enquête, avec son nombre d'informations. Supprimer un dossier efface aussi ses notes et ses pièces jointes.

### Carte d'une enquête

![Carte d'une enquête : informations reliées à leur origine](docs/images/pepe-carte.jpg)

Chaque information est une carte, reliée à celle qui l'a fait trouver. Zoomez, déplacez, ou demandez à ranger.

### Fiche d'une information

![Fiche d'une information et recherches possibles](docs/images/pepe-fiche.jpg)

La colonne de droite montre les détails et les recherches adaptées au type. Celles qui demandent une clé le disent.

### Veille

![Flux et pages surveillés](docs/images/pepe-veille.jpg)

Suivez des flux et des pages. Un élément intéressant se verse dans un dossier.

### Sources de veille

![Sources suivies](docs/images/pepe-sources.jpg)

Ajoutez, coupez ou relancez une source.

### OSINT Framework

![Annuaire de ressources OSINT](docs/images/pepe-annuaire.jpg)

Un annuaire classé par type d'information. Certaines entrées se lancent sans quitter PePe.

### OSINT4All

![Second annuaire de ressources](docs/images/pepe-osint4all.jpg)

Un second annuaire, avec une recherche par nom.

### Réglages

![Clés API](docs/images/pepe-reglages.jpg)

Les clés facultatives. Une clé enregistrée n'est plus jamais affichée.

### Mode sombre

![La carte en mode sombre](docs/images/pepe-sombre.jpg)

Le bouton en bas du menu change de thème. Le choix est gardé dans le navigateur.

## Compte

PePe a un seul compte, celui du `.env`. L'interface ne permet pas d'en créer d'autres.

## Sauvegarder et restaurer

```bash
./backup.sh                    # dans backups/
./backup.sh /mnt/sauvegardes   # dans un autre dossier
```

L'archive contient la base, les pièces jointes et le fichier `.env`. PePe continue de tourner. Les 14 dernières archives sont gardées, ou un autre nombre avec `KEEP=30 ./backup.sh`.

Pour une sauvegarde chaque nuit à 2 h 17, ajoutez cette ligne avec `crontab -e`, en adaptant les chemins. Choisissez si possible un autre disque :

```
17 2 * * * /chemin/vers/PePe/backup.sh /mnt/sauvegardes
```

### Chiffrer les archives

Une archive contient des mots de passe. Pour la chiffrer, créez une fois un fichier de clé :

```bash
(umask 077; openssl rand -hex 32 > ~/.pepe-backup.key)
```

Donnez ensuite son chemin à `backup.sh`, `restore.sh` et `update.sh`, y compris dans la ligne `crontab` :

```bash
BACKUP_KEY_FILE=~/.pepe-backup.key ./backup.sh
```

Gardez une copie de la clé hors du serveur. Sans elle, l'archive est perdue.

### Restaurer

```bash
./restore.sh backups/pepe-2027-01-31_021700.tar.gz
```

Le script sauvegarde les données actuelles, puis les remplace. Sur une machine neuve, clonez le dépôt et lancez la même commande : elle installe d'abord PePe avec le `.env` de l'archive. Si l'ancienne installation était en HTTPS, lancez ensuite `./install.sh --https`.

## Mettre à jour

```bash
./update.sh
```

Le script sauvegarde, récupère la nouvelle version, reconstruit et vérifie que PePe répond. Sinon, il remet l'ancienne version avec ses données. Il signale aussi les réglages ajoutés à `.env.example`. PePe s'arrête quelques secondes au redémarrage.

Les changements de chaque version sont dans [CHANGELOG.md](CHANGELOG.md).

## Arrêter ou désinstaller

```bash
docker compose stop       # arrêter, tout garder
docker compose start      # relancer
docker compose down       # supprimer les conteneurs, garder les données
docker compose down -v    # tout supprimer, données comprises
```

La dernière commande est définitive.

## API

L'interface passe par une API JSON que vous pouvez appeler. Les exemples utilisent `curl` et `jq`.

```bash
JETON=$(curl -s http://localhost:7000/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"vous@exemple.fr","password":"votre mot de passe"}' | jq -r .token)

curl -s http://localhost:7000/api/cases -H "Authorization: Bearer $JETON"
```

| Requête | Effet |
|---|---|
| `GET /api/cases`, `POST /api/cases` | Liste des dossiers, création |
| `GET /api/cases/:id` | Un dossier et sa carte |
| `POST /api/cases/:id/entities` | Ajoute une information : `{"type":"domain","value":"exemple.fr"}` |
| `GET /api/transforms` | Recherches disponibles, avec leur identifiant |
| `POST /api/entities/:id/run/:transform` | Lance une recherche |
| `POST /api/cases/:id/auto` | Enquête automatique |
| `GET /api/cases/:id/export` | Export JSON |
| `GET /api/health` | État du serveur, sans jeton |

## Dépannage

Commencez par le journal :

```bash
docker compose ps
docker compose logs --tail 50 backend
```

| Problème | Cause probable | Que faire |
|---|---|---|
| `JWT_SECRET` refusé au démarrage | Valeur vide, trop courte ou recopiée du modèle | Mettez le résultat de `openssl rand -hex 32` dans `.env`, puis `docker compose up -d` |
| `Authentication failed against database` | `POSTGRES_PASSWORD` a changé après l'installation | Remettez l'ancienne valeur : la base a été créée avec elle |
| Page inaccessible depuis un autre poste | L'application n'écoute que sur la machine | Voir [Ouvrir l'accès](#ouvrir-laccès) |
| « port is already allocated » | Un autre programme utilise le port 7000 | Arrêtez-le, ou changez le premier `7000` de la ligne `ports` dans `docker-compose.yml` |
| Certificat HTTPS refusé par le navigateur | Le domaine ne pointe pas vers le serveur, ou le port 80 est fermé | Corrigez, puis lisez `docker compose -f docker-compose.yml -f docker-compose.https.yml logs caddy` |
| Un changement dans `.env` ne fait rien | Le conteneur garde les anciennes valeurs | `docker compose up -d` (pas `restart`) |
| Une recherche est « indisponible » | L'outil ne s'est pas installé | `docker compose build --no-cache backend`, puis `docker compose up -d` |
| « clé requise » | La recherche a besoin d'une clé API | *Réglages* |
| Une recherche ne trouve rien | Site changé, quota atteint ou serveur bloqué | Réessayez plus tard, ou depuis un autre réseau |
| Aucune recherche ne part | Sortie coupée | `PEPE_ALLOW_EGRESS=true` |

### Mot de passe oublié

L'interface ne propose pas de le changer, et modifier `SEED_ADMIN_PASSWORD` après le premier démarrage n'a pas d'effet. Cette commande donne un nouveau mot de passe à un compte local :

```bash
docker compose exec backend node -e '
  const { PrismaClient } = require("@prisma/client"), bcrypt = require("bcryptjs"), [email, mdp] = process.argv.slice(1);
  new PrismaClient().user.update({ where: { email }, data: { password: bcrypt.hashSync(mdp, 12) } })
    .then(() => console.log("Mot de passe changé."), () => console.log("Compte introuvable."))
    .finally(() => process.exit())' vous@exemple.fr 'nouveau mot de passe'
```

## Questions fréquentes

**Est-ce légal ?**
Consulter une source publique l'est en général. Réunir des données sur une personne est un traitement de données personnelles : le RGPD s'applique. En cas de doute, demandez à un juriste.

**La personne cherchée est-elle prévenue ?**
Pas par PePe. Un site interrogé peut le faire, ou garder une trace de la visite.

**PePe me rend-il anonyme ?**
Non. Les sites voient l'adresse IP de votre serveur.

**Pourquoi si peu de résultats ?**
Des sites bloquent les serveurs d'hébergeurs, limitent les demandes ou ont changé. Essayez plus tard, avec une clé, ou depuis un autre réseau.

**Peut-on travailler à plusieurs ?**
PePe a un seul compte. Pour partager, exportez le dossier en JSON.

**Les clés API sont-elles obligatoires ?**
Non. Sans clé, seules les recherches Hunter, Shodan, Have I Been Pwned et VirusTotal manquent.

## Sécurité et limites

- PePe n'a pas reçu d'audit de sécurité externe. Gardez-le sur un accès privé : tunnel SSH ou VPN.
- Les sites interrogés voient l'adresse IP de votre serveur. PePe ne vous rend pas anonyme.
- Les recherches lancées sont journalisées dans la base.
- Les clés saisies à l'écran sont en clair dans la base. Protégez vos sauvegardes.
- Les adresses de votre réseau interne sont refusées au départ, pour que PePe ne serve pas à les atteindre.

## Commandes utiles

À lancer depuis le dossier du dépôt.

| Commande | Effet |
|---|---|
| `./install.sh` | Crée `.env`, construit les images, démarre et affiche les identifiants |
| `DOMAIN=pepe.exemple.fr ./install.sh --https` | Pareil, avec un certificat Let's Encrypt |
| `./install.sh --proxy` | Pareil, derrière un proxy en conteneur |
| `./backup.sh [dossier]` | Fait une archive de la base, des fichiers et du `.env` |
| `./restore.sh <archive>` | Remet une archive, après avoir sauvegardé l'état actuel |
| `./update.sh` | Sauvegarde, installe la nouvelle version, et revient en arrière si elle ne répond pas |
| `docker compose ps` | État des conteneurs |
| `docker compose logs -f backend` | Journal en direct, Ctrl+C pour sortir |
| `docker compose restart backend` | Redémarre sans relire `.env` |
| `docker compose up -d` | Applique un changement du `.env` |
| `curl http://localhost:7000/api/health` | Répond quand l'application tourne |

## Contenu du dépôt

| Chemin | Rôle |
|---|---|
| `backend/src/` | Code du serveur |
| `backend/src/transforms/` | Les recherches, une entrée chacune |
| `backend/prisma/schema.prisma` | Tables de la base |
| `backend/public/` | Interface web, polices et bibliothèques, servies sans CDN |
| `docker-compose.yml` | Installation de base |
| `docker-compose.https.yml`, `Caddyfile` | HTTPS automatique avec Caddy |
| `docker-compose.together.yml` | Installation derrière un proxy en conteneur |
| `.env.example` | Modèle de configuration, à copier en `.env` |
| `tests/run.sh` | Vérifications lancées aussi par GitHub |
| `CHANGELOG.md` | Ce qui change à chaque version |

## Glossaire

| Mot | Sens |
|---|---|
| crt.sh | Base publique des certificats émis |
| Entité | Une information posée sur la carte |
| EXIF | Données cachées dans une photo : appareil, date, parfois position |
| OSINT | Recherche en sources ouvertes |
| Pivot | Passer d'une information à une autre qui lui est liée |
| RDAP, WHOIS | Fiches publiques de propriété d'un domaine |
| Transform | Nom technique d'une recherche dans le code |

## Travailler sur le code

Le back-end Node.js (Express) sert l'API et une page HTML sans étape de build. Les recherches sont dans `backend/src/transforms/`. Pour en ajouter une, copiez une entrée voisine : `id`, `name`, `inputTypes` et une fonction `run`.

```bash
npm --prefix backend ci
(cd backend && npx prisma generate)
tests/run.sh
```

`tests/run.sh` vérifie les pages, le refus des secrets d'exemple, le blocage des adresses internes, la lecture des résultats d'outils, les scripts et les fichiers Compose. Il n'a besoin ni de base ni de conteneur. Sur GitHub, chaque proposition lance ces tests, cherche les failles connues dans les dépendances et construit l'image. Dependabot propose les mises à jour chaque semaine.

Pour publier une version : complétez `CHANGELOG.md`, puis `git tag v2.4.0` et `git push --tags`.

## Licence

[MIT](LICENSE). Le dépôt contient aussi les polices Atkinson Hyperlegible Next et Mono, Cytoscape.js, asciinema-player et les icônes Lucide, avec leur licence dans `backend/public/suite/`. Les outils installés dans l'image gardent la leur.
