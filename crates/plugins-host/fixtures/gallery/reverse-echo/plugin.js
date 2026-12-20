// Reverse Echo (example plugin)
// Tier A (sandboxed QuickJS) Artemis plugin. See manifest.toml for capabilities.


artemis.registerTool({
  name: "demo.reverse",
  description: "Reverse the characters of the input string.",
  tier: "low",
  schema: {"type":"object","properties":{"input":{"type":"string","description":"The string to reverse."}},"required":["input"]},
  handler: (args) => {
    const reverse = String(args.input).split('').reverse().join('');
    return reverse;
  },
});
