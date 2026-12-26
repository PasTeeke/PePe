# ── PePe — image backend + outils OSINT ────────────────────────────────────
# Base Node (Debian slim) : nécessaire pour installer proprement les outils
# OSINT Python et leurs dépendances natives (sharp, etc.).
FROM node:24-bookworm-slim

ENV NODE_ENV=production \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PIP_NO_CACHE_DIR=1

# Dépendances système + Python + git + exiftool (métadonnées tout format).
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-venv git ca-certificates curl \
      libvips42 libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/*

# ── Outils OSINT (best-effort : un échec n'interrompt pas le build) ─────────
# Maigret (500+ sites, extraction d'infos), holehe (e-mail).
RUN pip3 install --break-system-packages \
      maigret holehe \
    || echo ">> Certains outils pip n'ont pas pu s'installer (voir logs)."

# Outils locaux supplémentaires : typosquat, énum DNS, comptes par numéro, WAF.
RUN pip3 install --break-system-packages \
      dnstwist dnsrecon ignorant wafw00f socialscan \
    || echo ">> Certains outils locaux additionnels non installés."

# Personnes, documents et sous-domaines. Chaque outil a son propre environnement Python :
# leurs versions se contredisent, et l'échec de l'un ne doit pas priver des autres.
# theHarvester et Blackbird ne sont pas sur PyPI ; le PyMeta de PyPI (pymetasec 1.1.1) ne démarre pas.
ARG HARVESTER_VERSION=4.8.0
ARG PYMETA_COMMIT=db8a80b036653cae3d4a55d4c0d374d6a23e699d
ARG BLACKBIRD_COMMIT=471ef970b4cd
RUN tool() { n=$1; shift; python3 -m venv "/opt/$n" && "/opt/$n/bin/pip" install -q "$@" && ln -s "/opt/$n/bin/$n" /usr/local/bin/ || echo ">> $n non installé."; }; \
    tool ghunt ghunt; tool toutatis toutatis; \
    tool pymeta "git+https://github.com/m8sec/pymeta@${PYMETA_COMMIT}" tldextract; \
    tool theHarvester "git+https://github.com/laramies/theHarvester@${HARVESTER_VERSION}" "pycares<5"
RUN ( git clone -q https://github.com/p1ngul1n0/blackbird /opt/blackbird && cd /opt/blackbird && git checkout -q "$BLACKBIRD_COMMIT" \
      && python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt \
      && printf '#!/bin/sh\ncd /opt/blackbird && exec .venv/bin/python blackbird.py "$@"\n' > /usr/local/bin/blackbird \
      && chmod +x /usr/local/bin/blackbird ) \
    || echo ">> blackbird non installé."

# Sherlock : le paquet pip 'sherlock-project' fournit la commande 'sherlock'.
RUN pip3 install --break-system-packages sherlock-project \
    || echo ">> sherlock-project non installé."

# OnionSearch (recherche darkweb via moteurs clearnet).
RUN pip3 install --break-system-packages onionsearch \
    || echo ">> onionsearch non installé."

# PhoneInfoga (binaire Go) — analyse de numéros de téléphone.
RUN set -e; \
    ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in amd64) A=x86_64;; arm64) A=arm64;; *) A=x86_64;; esac; \
    ( curl -fsSL "https://github.com/sundowndev/phoneinfoga/releases/latest/download/phoneinfoga_Linux_${A}.tar.gz" -o /tmp/pi.tgz \
      && tar -xzf /tmp/pi.tgz -C /usr/local/bin phoneinfoga \
      && chmod +x /usr/local/bin/phoneinfoga && rm -f /tmp/pi.tgz \
      && phoneinfoga version ) \
    || echo ">> PhoneInfoga non installé (analyse de numéro indisponible)."

WORKDIR /app/backend

# Dépendances Node (couche cachée tant que package.json ne change pas).
COPY backend/package*.json ./
RUN npm ci --omit=dev

# Prisma : générer le client.
COPY backend/prisma ./prisma
RUN npx prisma generate

# Code applicatif.
COPY backend/ ./

# Entrypoint : db push + seed + démarrage.
COPY backend/docker-entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 7000
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
