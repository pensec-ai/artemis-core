# Artemis Core — local test-target lab (deliberately vulnerable, insecure by design).
#
#   docker build -t artemis-lab:latest .
#
# The build context is this `test-target/` directory (self-contained). The lab
# serves the free-range playground (/) and the guided walkthrough
# (/walkthrough.html) over HTTP (4000), HTTPS/h1 (4443), HTTPS/h2 (4444), with a
# WebSocket echo mounted on the HTTP and HTTPS listeners (ws://.../ws-echo).
#
# DO NOT expose this to the internet: every endpoint is intentionally weak
# (reflected XSS, error-based SQLi, open redirect, leaked secrets/tokens, missing
# security headers, …) so you can exercise the Artemis proxy, scanner and tools
# against a live target. Point Artemis Core (or the Quiver MCP server) at it and
# fire away. See examples/lab/README.md.

FROM node:22-slim

# Non-root: the lab needs no privileges and writes only its TLS cert cache.
WORKDIR /app

# Install deps first for layer caching. There is no package-lock.json in the
# tree (the lab ships a pnpm lockfile), so `npm install` resolves the small,
# pinned dependency set from package.json.
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

# App sources. .dockerignore keeps node_modules and the host's .cache out so the
# container generates its own self-signed cert on first boot.
COPY . .

# The self-signed TLS cert is generated at boot and cached under ./.cache; make
# the app dir writable by the unprivileged `node` user.
RUN mkdir -p .cache && chown -R node:node /app
USER node

# Bind the TLS listeners on all interfaces so the published ports are reachable
# from the host (the HTTP listener already binds 0.0.0.0; TLS_HOST defaults to
# loopback, which would be unreachable across the container boundary).
ENV TLS_HOST=0.0.0.0

# HTTP, HTTPS/h1, HTTPS/h2. The WebSocket echo rides the HTTP/HTTPS listeners.
EXPOSE 4000 4443 4444

CMD ["node", "server.js"]
