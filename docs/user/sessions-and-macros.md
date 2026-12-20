# Sessions, macros and rate limits

When a target requires authentication, Artemis can keep tools logged in by
replaying a login flow and managing cookies. It can also throttle traffic so
you do not overwhelm a host.

## Macros

A macro is a saved sequence of requests, typically a login flow, that
Artemis can replay to obtain fresh credentials. Select the requests in the
Proxy history, right-click and choose **Save N requests as macro…**, or use the
tools:

- `macros.record`: save a macro from a set of captured exchanges, marking
  which values to extract (e.g. a CSRF token) and where to inject them.
- `macros.list`: list saved macros.
- `macros.replay`: replay a macro (this sends auth traffic, so it is a
  high-risk action).

## Session rules

A session rule binds a macro, a cookie jar and an optional logout detector to
a set of tools and a host/path scope, so that (for example) the scanner
re-runs the login macro automatically whenever it detects it has been logged
out. The first enabled rule that binds the tool and covers the host and path
applies. Its cookies replace the request's `Cookie` header; an empty jar is
filled by running the macro first, and a logged-out response re-runs the macro
and retries the request once.

- `session_rules.set`: create or update a session rule.
- `session_rules.list`: list session rules.
- `session_rules.cookie_jar`: inspect the live cookies a rule is holding.

## Rate limiting

To stay polite (or stealthy), cap the request rate, concurrency and a circuit
breaker per host:

- `ratelimit.set`: set a per-host rate, concurrency and breaker policy (an
  empty host sets the global default). `clear: true` removes a host's override.
- `ratelimit.get`: read the current policy.
