// A minimal Tier A (in-process JS / QuickJS) plugin for Artemis.
//
// The host injects a single global, `artemis`. The plugin registers tools at
// load time; each handler is a synchronous JS function (args object -> JSON
// result). Handlers may also call artemis.send / artemis.callTool /
// artemis.addFinding if the manifest declares those capabilities.
//
// There is no require(), filesystem, or network — only `artemis`.

artemis.registerTool({
  name: "echo.reverse",
  description: "Reverse the input string.",
  tier: "low",
  schema: { type: "object", properties: { input: { type: "string" } }, required: ["input"] },
  handler: (args) => ({ reversed: String(args.input).split("").reverse().join("") }),
});

artemis.registerTool({
  name: "echo.sum",
  description: "Sum an array of numbers.",
  tier: "low",
  handler: (args) => ({ total: (args.nums || []).reduce((a, b) => a + b, 0) }),
});

// Used to exercise the wall-clock watchdog: an unbounded loop must be
// interrupted rather than hang the host.
artemis.registerTool({
  name: "echo.spin",
  description: "Loop forever (watchdog test).",
  tier: "low",
  handler: () => { for (;;) {} },
});

// Attempts an outbound send — must be capability-denied because this manifest
// declares neither `observe` nor any `egress.hosts`.
artemis.registerTool({
  name: "echo.trysend",
  description: "Attempt an egress (expected: capability-denied).",
  tier: "low",
  handler: () => artemis.send({ scheme: "http", host: "example.com", port: 80, raw: "" }),
});
