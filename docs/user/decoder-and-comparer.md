# Decoder and Comparer

Two utility tools for inspecting data: Decoder transforms bytes through
encode/decode/hash chains, and Comparer diffs two payloads.

## Decoder

Open the Decoder view, paste some input, and build a pipeline of operations:
base64, URL, hex, gzip, HTML entities, JWT, and hashes such as MD5, SHA-1,
SHA-256 and BLAKE3. Each step feeds the next. The tools are:

- `decoder.transform`: run an explicit pipeline of encode/decode/hash steps.
- `decoder.smart`: auto-detect and decode layered encodings in one shot.
- `decoder.list_ops`: list the available decoder operations and their
  arguments.

## Comparer

Comparer highlights the differences between two blobs: two responses, two
tokens, or a request before and after editing. Use `comparer.diff`, choosing a
granularity (word, line, byte or HTTP-token). The Comparer view shows the
aligned diff with inserts, deletes and replacements marked.

## Typical use

Decode a suspicious cookie with `decoder.smart`, tweak one request in
Repeater, then `comparer.diff` the two responses to see exactly what your
change affected.
