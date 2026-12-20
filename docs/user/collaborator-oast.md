# Collaborator (out-of-band / OAST)

The Collaborator detects out-of-band interactions: vulnerabilities that cause
the target to call back to a server you control (DNS, HTTP, HTTPS or SMTP),
such as blind SSRF, blind XXE and some injection classes.

## How it works

1. Mint a unique payload with `collaborator.generate_payload`. It carries a
   one-off subdomain plus HTTP and SMTP addresses.
2. Place that payload into a request (by hand in Repeater, or as an Intruder
   payload) and send it.
3. If the target resolves or connects to the payload, the Collaborator records
   the interaction.
4. Poll for interactions with `collaborator.poll`; each one (DNS lookup, HTTP
   hit, SMTP delivery) tells you the injection reached an out-of-band path.

## Availability and configuration

Check whether an OAST server is reachable with `collaborator.status`. By
default Artemis can run a local-only collaborator; point it at a self-hosted
out-of-band domain with `collaborator.configure`. The Collaborator view shows
minted payloads and the interactions they have received.
