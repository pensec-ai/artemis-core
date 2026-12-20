# Proxy, interception and match-and-replace

The intercepting proxy is the heart of Artemis: it captures every HTTP and
HTTPS request/response pair, can pause traffic for manual editing, and can
rewrite messages on the fly.

## Capturing traffic

Start and stop the proxy from the Proxy view, or with the `proxy.start` and
`proxy.stop` tools; `proxy.status` reports whether it is running. Captured
exchanges stream into the Proxy grid. Use `proxy.list_requests` to page the
history and `proxy.get_exchange` to read one full request and response.
`proxy.clear_history` empties the capture log. WebSocket traffic is captured
too; browse frames in the WebSocket Frames view or with `proxy.ws_frames`.

## HTTPS and the CA

To read HTTPS traffic the proxy mints a leaf certificate per host from the
local root CA. Install and trust that CA in your browser or OS trust store so
pages load without certificate warnings.

## Intercepting (pausing) traffic

Turn interception on with `intercept.set_enabled` (or the toggle in the
Intercept view). Paused requests and responses queue up: list them with
`intercept.list`, read one with `intercept.get`, then release it (optionally
after editing) with `intercept.forward`, or discard it with
`intercept.drop`. Interception rules decide which messages pause automatically
and what the fallback action is; read and replace them with
`intercept.rules_get` and `intercept.rules_set`. WebSocket frames have their
own per-frame interception: `intercept.ws_set_enabled`,
`intercept.ws_pending`, `intercept.ws_forward` and `intercept.ws_drop`.

## Match-and-replace (rewrite rules)

Rewrite rules automatically transform matching requests or responses, for
example injecting a header or substituting a body string. Manage them in the
Rewrite Rules panel or with `proxy.rewrite_rules_get` and
`proxy.rewrite_rules_set`, and dry-run a rule against a sample with
`proxy.rewrite_test`.

## The site map

Artemis aggregates captured endpoints into a site map, viewable in the Site
Map view or via `sitemap.get`, so you can see the structure of a target at a
glance.
