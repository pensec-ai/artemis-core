# Repeater

Repeater is for sending a single request by hand and iterating on it: tweak a
header, a parameter or the body, resend, and compare responses.

## Sending a request

Open the Repeater view, paste or edit a raw request, and send it. The matching
tool is `repeater.send`, which sends or replays one request and returns the
response. Because it generates outbound traffic the target host must be in
scope, and the in-app agent treats `repeater.send` as a high-risk action that
needs operator approval.

## Starting from a captured exchange

Rather than typing a request from scratch, seed Repeater from something you
already captured in the proxy. Use `repeater.from_exchange` to turn a captured
exchange into an editable Repeater request, then modify and resend it.

## Typical workflow

1. Find an interesting request in the Proxy grid (`proxy.list_requests`).
2. Send it to Repeater (`repeater.from_exchange`).
3. Edit a parameter and resend (`repeater.send`); watch how the response
   changes.
4. Once you have a request worth fuzzing, hand it to Intruder.
