# Artemis GUI, the lab, in one command

A throwaway, deliberately-vulnerable local target for exercising every Artemis
Core feature against something live. It serves two things:

- **`/`**, a **free-range playground**: a page of buttons that fire reflected
  XSS, error-based SQLi, an open redirect, leaked secrets and weak tokens, a JWT,
  missing security headers, a crawlable `/site/*` tree, WebSocket echo, and HTTP/2
, one click per Artemis tool to point the proxy/scanner/decoder/comparer at.
- **`/walkthrough.html`**, a **guided tour** that walks you tool-by-tool
  (proxy → repeater → intruder → decoder → comparer → scanner → crawler ...).

> **Insecure by design.** Every endpoint is intentionally weak. The compose file
> publishes only on `127.0.0.1`. Don't expose it to the internet.

## Run it

### With Docker

```sh
docker compose up --build          # build + start the lab
# then open:
#   http://localhost:4000/, free-range playground
#   http://localhost:4000/walkthrough.html, guided tour
docker compose down                # stop and remove
```

Ports (loopback only): **4000** HTTP + WebSocket echo, **4443** HTTPS/h1 + `wss`,
**4444** HTTPS/h2. The HTTPS listeners use a self-signed cert generated on first
boot, trust it on first use (Artemis' proxy CA handles this for you).

### Without Docker (bare Node)

```sh
cd ../../test-target
npm install            # or: pnpm install
node server.js         # http://127.0.0.1:4000  (PORT / HTTPS_PORT / HTTP2_PORT override)
node smoke.js          # optional self-test: hits every endpoint, asserts the shape
```

## Point Artemis GUI at it

1. Start Artemis GUI and note its proxy listener (e.g. `127.0.0.1:8080`).
2. Send traffic through that proxy to the lab, browse
   `http://localhost:4000/` with the browser/client configured to use the
   Artemis proxy, or use the "h2 GET" / WebSocket buttons on the playground.
3. Watch the exchanges land in Artemis' history, then drive the scanner,
   repeater, intruder, decoder and comparer against them. The playground page
   names which tool each button is for.

For HTTPS, point the proxy at `https://localhost:4443` (h1) or
`https://localhost:4444` (h2); accept/trust the self-signed cert.

To drive the lab through the **Quiver MCP server** instead (for an AI harness or
agent builder), see [`../quiver-playground/`](../quiver-playground/).

## Files

| File | What it is |
|---|---|
| `docker-compose.yml` | Builds `../../test-target/Dockerfile` and publishes the lab's ports on loopback. |
| `../../test-target/Dockerfile` | Node image for the lab (self-contained to `test-target/`). |
| `../../test-target/server.js` | The lab itself (HTTP/HTTPS/h2/WS). |
| `../../test-target/smoke.js` | Self-test, run it before Artemis to rule out fixture bugs. |
