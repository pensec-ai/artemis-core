# Plugins and extensions

Plugins add new **bus tools** and **scanner checks** to Artemis. A loaded
plugin's tools work everywhere native ones do (the GUI, Arti, MCP clients), and
its checks run inside the scanner. See [PLUGINS.md](../PLUGINS.md) for how to
write one.

## Installing a plugin

1. Open the **Extensions** tab. The top row shows your **plugin folder**; use
   **copy path** to open it in your file manager.
2. Copy (or unzip) the plugin's folder, the one containing `manifest.toml`,
   into the plugin folder, then press **refresh**.
3. The plugin appears under *In the plugin folder, not loaded*. Click
   **load**. The confirmation lists exactly what you are granting: the
   capabilities (register tools/checks, observe traffic, file findings, call
   other tools) and the hosts it may send to.
4. Loaded plugins show their tools, scanner checks, and egress. **unload**
   removes a plugin and its tools.

Plugins load only from the plugin folder; a manifest cannot point Artemis at
files elsewhere.

## What a loaded plugin does

- **Tools** join the tool bus. Ask Arti to use them, or call them from an MCP
  client; their argument schema is part of their description.
- **Passive checks** run on every response that passes through the proxy while
  passive scanning is on (the toggle in **Issues**). Their findings appear in
  Issues next to the built-in scanner's.
- **Active checks** run when you **Active scan** an exchange (right-click it in
  **Proxy**). Their requests go through the scope gate like every other request,
  so the target must be in scope.

## Safety

- **Tier A** plugins (JavaScript) run in a sandbox with no file or network
  access beyond what their manifest declares, under memory and time limits.
- **Tier B** (subprocess) plugins are native programs running with your full
  user privileges, so they are **not** sandboxed. They stay disabled until you
  enable them in Extensions (*Enable subprocess plugins*). Only enable
  this for code you trust as you would any program you run.
- Loading runs third-party code, so `plugins.load` is a high-risk action that
  the operator approves. Keep only plugins you trust in the plugin folder.

## Tools

- `plugins.list`: list the plugins currently loaded.
- `plugins.load`: load a plugin folder from the plugin directory.
- `plugins.unload`: unload a plugin.
