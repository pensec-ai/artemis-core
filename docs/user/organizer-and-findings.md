# Organizer and findings

Two complementary places to keep track of your work: findings are confirmed or
candidate vulnerabilities, and the Organizer is a lightweight triage shelf.

## Findings

Findings live in the Issues view. The scanner creates them automatically, and
you can author or triage them yourself:

- `findings.list`: query findings, filtered by severity, host and so on.
- `findings.get`: read one finding with its evidence.
- `findings.create`: author a finding by hand.
- `findings.update`: change a finding's status (e.g. triaged, false
  positive) or details.

## The Organizer shelf

The Organizer is where you park interesting exchanges or findings to revisit,
like a to-do shelf. From the Organizer view, or with the tools:

- `organizer.add`: shelve an exchange or a finding with a note and a label.
- `organizer.list`: list shelved items, newest first.
- `organizer.set_status`: mark an item todo or done.
- `organizer.remove`: take an item off the shelf.

## Understanding a target

`target.analyze` summarises a target from the traffic you have captured (the
observed hosts, paths and parameters), a good first step before deciding what
to scan or fuzz.

## Proof-of-concept generation

For some findings you will want a reproducible proof of concept:

- `csrf.generate_poc`: build a CSRF proof-of-concept HTML page from a
  request.
- `clickbandit.generate`: build a clickjacking proof-of-concept page.
