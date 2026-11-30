FROM rust:1.100.0-trixie@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS backend
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY plugins ./plugins
COPY src ./src
RUN cargo build --release --locked --bin mailbridge

FROM node:22.23.5-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6 AS deps

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ \
    make \
    python3 \
    && rm -rf /var/lib/apt/lists/*

COPY package*.json ./
RUN npm ci --omit=dev

FROM node:22.23.5-trixie-slim@sha256:f0960f8dc047f358e3fb428f36ccba21732194fa5f0cac849f401e63e62fb9e6

ENV DEBIAN_FRONTEND=noninteractive \
    NODE_ENV=production \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gnupg \
    spamd \
    && install -m 0755 -d /usr/share/keyrings \
    && curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg \
      | gpg --dearmor -o /usr/share/keyrings/cloudflare-main.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
      > /etc/apt/sources.list.d/cloudflared.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends cloudflared \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/run/spamassassin /var/lib/spamassassin /var/log/spamassassin /etc/default /app /app/data /app/data/queue /app/secrets \
    && echo "ENABLED=1" > /etc/default/spamassassin \
    && echo 'OPTIONS="--create-prefs --max-children 5 --helper-home-dir"' >> /etc/default/spamassassin \
    && chown -R node:node /var/run/spamassassin /var/lib/spamassassin /var/log/spamassassin /app /home/node

WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY --chown=node:node package*.json ./
COPY --chown=node:node . .

COPY --from=backend /source/target/release/mailbridge /app/mailbridge

RUN chmod +x /app/entrypoint.sh

USER node

EXPOSE 3090 2525

ENTRYPOINT ["/app/entrypoint.sh"]
