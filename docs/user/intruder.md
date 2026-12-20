# Intruder

Intruder automates sending many variations of a request, fuzzing payloads
into marked positions, and tabulates the responses so you can spot anomalies.

## Attack types

Intruder supports four attack types, chosen in the Intruder attack panel:

- **sniper**: one payload set, cycled through each marked position in turn. The
  other positions keep their original text.
- **battering_ram**: one payload set, the same payload placed in every
  position at once.
- **pitchfork**: multiple payload sets advanced in lockstep (position 1 from
  set 1, position 2 from set 2, and so on).
- **cluster_bomb**: multiple payload sets, every combination (a cartesian
  product).

## Payloads and processors

Mark insertion points in the request, attach payload sets (wordlists, numbers,
and so on), and optionally chain payload processors (encode, hash, prefix) that
transform each payload before it is sent. Preview what a processor does to a
sample payload with `intruder.test_processor`.

## Running and reading an attack

Launch an attack with `intruder.launch` (high-risk: it generates outbound
traffic, so the target must be in scope and the operator approves). Poll
progress and the results table with `intruder.get_results`, and stop a running
attack early with `intruder.cancel`. The Intruder results table lets you sort
and grep the responses by status, length and extracted values. Each attack keeps
its last 100,000 results, with up to 256 MB of the newest requests and responses.

## Feeding Sequencer

If you are fuzzing to harvest tokens (session ids, CSRF tokens), you can pull
an extract column straight from an Intruder attack into Sequencer for
randomness analysis; see the Sequencer guide.
