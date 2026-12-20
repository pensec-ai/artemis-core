// Smart Decode (example plugin)
// Tier A (sandboxed QuickJS) Artemis plugin. See manifest.toml for capabilities.


var __B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
function __b64enc(s) {
  var b = unescape(encodeURIComponent(String(s))), o = '', i = 0;
  while (i < b.length) {
    var c1 = b.charCodeAt(i++), c2 = b.charCodeAt(i++), c3 = b.charCodeAt(i++);
    var e1 = c1 >> 2, e2 = ((c1 & 3) << 4) | (c2 >> 4), e3 = ((c2 & 15) << 2) | (c3 >> 6), e4 = c3 & 63;
    if (isNaN(c2)) { e3 = e4 = 64; } else if (isNaN(c3)) { e4 = 64; }
    o += __B64.charAt(e1) + __B64.charAt(e2) + (e3 === 64 ? '=' : __B64.charAt(e3)) + (e4 === 64 ? '=' : __B64.charAt(e4));
  }
  return o;
}
function __b64dec(s) {
  var str = String(s).replace(/[^A-Za-z0-9+/]/g, ''), o = '', i = 0;
  while (i < str.length) {
    var rem = str.length - i;
    var b1 = __B64.indexOf(str.charAt(i++));
    var b2 = rem > 1 ? __B64.indexOf(str.charAt(i++)) : 0;
    var b3 = rem > 2 ? __B64.indexOf(str.charAt(i++)) : -1;
    var b4 = rem > 3 ? __B64.indexOf(str.charAt(i++)) : -1;
    o += String.fromCharCode((b1 << 2) | (b2 >> 4));
    if (b3 >= 0) o += String.fromCharCode(((b2 & 15) << 4) | (b3 >> 2));
    if (b4 >= 0) o += String.fromCharCode(((b3 & 3) << 6) | b4);
  }
  try { return decodeURIComponent(escape(o)); } catch (e) { return o; }
}

artemis.registerTool({
  name: "demo.smart_decode",
  description: "Auto-detect and decode an encoded buffer via decoder.smart.",
  tier: "low",
  schema: {"type":"object","properties":{"input":{"type":"string","description":"The possibly-encoded text."}},"required":["input"]},
  handler: (args) => {
    const base64encode = __b64enc(args.input);
    const jsonstringify = JSON.stringify(base64encode);
    const text = `{"input_b64":${jsonstringify}}`;
    const jsonparse = JSON.parse(String(text));
    const result = artemis.callTool("decoder.smart", jsonparse);
    return result;
  },
});
