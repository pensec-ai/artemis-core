# Sequencer

Sequencer measures the randomness of tokens (session identifiers, CSRF
tokens, password-reset tokens) to judge whether they are predictable.

## Analysing a sample of tokens

Collect a set of tokens and run the randomness battery with
`sequencer.analyze`. It computes entropy estimates and runs FIPS-style
statistical tests across the bits of the sample, reporting how much effective
entropy each token position carries. The Sequencer view charts the results.

## Collecting tokens from Intruder

The usual way to gather a large token sample is to fire an Intruder attack that
captures the token from each response into an extract column, then pull that
column straight into Sequencer with `sequencer.collect_from_intruder`. That
saves copying tokens by hand.

## Reading the result

Low entropy or failed statistical tests suggest a token is guessable, a
finding worth recording. High entropy across a large sample is reassuring but
not proof of security.
