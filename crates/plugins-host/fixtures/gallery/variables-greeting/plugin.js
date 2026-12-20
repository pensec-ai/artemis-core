// Variable Greeting (example plugin)
// Tier A (sandboxed QuickJS) Artemis plugin. See manifest.toml for capabilities.


artemis.registerTool({
  name: "demo.greet",
  description: "Greet a user by a normalized handle.",
  tier: "low",
  schema: {"type":"object","properties":{"name":{"type":"string","description":"The raw user name."}},"required":["name"]},
  handler: (args) => {
    const lower = String(args.name).toLowerCase();
    let v_handle = lower;
    return `Hello, @${v_handle}!`;
  },
});
