// CVSS Severity Band (example plugin)
// Tier A (sandboxed QuickJS) Artemis plugin. See manifest.toml for capabilities.


artemis.registerTool({
  name: "demo.cvss_band",
  description: "Map a CVSS base score (0–10) to a severity label.",
  tier: "low",
  schema: {"type":"object","properties":{"score":{"type":"number","description":"CVSS base score, 0–10."}},"required":["score"]},
  handler: (args) => {
    const expr = ((score) => (score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score > 0 ? 'low' : 'info'))(args.score);
    return expr;
  },
});
