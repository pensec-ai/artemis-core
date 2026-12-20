# Getting started with Artemis

Artemis is a web-security testing toolkit: an intercepting HTTP/HTTPS proxy
plus Repeater, Intruder, Scanner, Crawler, Decoder, Comparer, Sequencer and
an OAST Collaborator, all driveable from the desktop GUI, from an external AI
client over MCP, or from Arti, the built-in copilot agent.

## Installing and launching

Launch the desktop app. On first run Artemis generates a local root
certificate authority (CA) used to mint leaf certificates for HTTPS
interception. Everything (captured traffic, findings, scope, macros) is stored
in a single project database in your data directory.

## The scope is deny-all by default

Nothing leaves your machine until you authorise a target. Traffic-generating
tools (Repeater, Intruder, Scanner, Crawler) refuse every host until it is in
scope. Set scope from the Scope view in the GUI, or with the `scope.set`
tool; read the current rules with `scope.get`. Scope rules match on host
suffix, host regex, path prefix and an HTTPS-only flag.

These tools also refuse loopback and internal addresses. To test a local or
internal target, turn on **Settings → Network → Allow private and loopback
targets**, or start Artemis with `ARTEMIS_ALLOW_PRIVATE_TARGETS=1`.

To open a different project database, such as an imported workspace, start
Artemis with `ARTEMIS_DATA_DIR` set to its directory.

## Capturing your first requests

1. Start the intercepting proxy from the Proxy view (or the `proxy.start`
   tool). Check it is running with `proxy.status`.
2. Configure your browser or client to use the proxy, and trust the Artemis
   CA so HTTPS pages load without warnings.
3. Browse the target. Captured request/response pairs appear in the Proxy
   grid; list them with `proxy.list_requests` and fetch a full exchange with
   `proxy.get_exchange`.

## Three ways to drive Artemis

- **The desktop GUI**: every feature has a view.
- **An external AI client over MCP**: any MCP-capable client can call the
  full tool catalogue. See the API guide.
- **Arti, the in-app copilot**: an embedded agent that uses the same tool bus.
  See "Arti, the AI copilot".
