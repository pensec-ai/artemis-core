# Arti, the AI copilot

Artemis embeds an AI agent, Arti, that can operate the whole toolkit
for you, and it exposes the same tools to external AI clients over the Model
Context Protocol (MCP).

## Connecting a model

Set a model provider and key from the agent settings. Keys are held in memory
only and never written to disk. Besides Anthropic, Artemis supports OpenAI and
any OpenAI-compatible or local endpoint, each configured as a provider.

## The tool bus and approvals

Every action (proxy, scope, Repeater, Intruder, scanner, and so on) is a
bus tool with a risk tier. Low-tier tools, such as reading history or decoding
a value, run automatically, and so do `proxy.start` and `proxy.stop`. Every
other tool asks the operator first, including anything that sends traffic
(`repeater.send`, `scanner.active_scan`, `crawler.start`) or widens the scope
(`scope.set`).

## Working memory: notes.remember and notes.recall

Arti keeps a working memory separate from the chat log so it can pin
observations and read them back later in the engagement:

- `notes.remember`: store a note. Give it a `kind` (`fact` for a verified
  observation, `hypothesis` for a working theory, `plan` for something to do, or
  `note`, the default) and the `content`. Returns the new note's id.
- `notes.recall`: read the working memory back, optionally filtered by a
  `kind` or a free-text `query` substring, newest first.

Use `notes.remember` to record a confirmed fact (for example "the login
endpoint lacks rate limiting") and `notes.recall` later to pick up where you
left off.

## Searching the user guide: docs.search

Arti can search this user guide so its advice matches how Artemis
actually works. `docs.search` takes a free-text `query` and returns the most
relevant guide sections (each with the source page, the heading and a short
snippet), ranked by relevance. Ask Arti how to do something and it can quote
the guide back with a citation instead of guessing.

## Saving and sharing an engagement

Export a portable snapshot of the whole project with `workspace.export`,
inspect a bundle without importing it using `workspace.manifest`, and restore
one with `workspace.import`.
