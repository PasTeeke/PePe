# PePe

PePe sert à mener une enquête en sources ouvertes (OSINT) sur un graphe. Vous partez d'une information (domaine, e-mail, pseudo, adresse IP), vous lancez des recherches, et les résultats s'ajoutent à la carte, reliés à leur origine.

**À n'utiliser que dans un cadre permis.** Les résultats peuvent être des données personnelles : ayez une raison légale de les collecter et de les garder.

![Une enquête : un domaine, son adresse, une adresse e-mail et les comptes trouvés](docs/images/pepe-carte.jpg)

Sommaire : [Fonctions](#fonctions) · [Installer](#installer) · [Mener une enquête](#mener-une-enquête) · [Ouvrir l'accès](#ouvrir-laccès) · [Configurer](#configurer) · [Sauvegarder](#sauvegarder-et-restaurer) · [Mettre à jour](#mettre-à-jour) · [Dépannage](#dépannage) · [Sécurité](#sécurité-et-limites)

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

## Sécurité et limites

- PePe n'a pas reçu d'audit de sécurité externe. Gardez-le sur un accès privé : tunnel SSH ou VPN.
- Les sites interrogés voient l'adresse IP de votre serveur. PePe ne vous rend pas anonyme.
- Les recherches lancées sont journalisées dans la base.
- Les clés saisies à l'écran sont en clair dans la base. Protégez vos sauvegardes.
- Les adresses de votre réseau interne sont refusées au départ, pour que PePe ne serve pas à les atteindre.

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
