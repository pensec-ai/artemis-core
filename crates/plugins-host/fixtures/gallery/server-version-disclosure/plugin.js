// Server Version Disclosure (example plugin)
// Tier A (sandboxed QuickJS) Artemis plugin. See manifest.toml for capabilities.


function __header(h, name) {
  if (!h) return null;
  name = String(name).toLowerCase();
  if (Array.isArray(h)) {
    for (var i = 0; i < h.length; i++) { if (h[i] && String(h[i][0]).toLowerCase() === name) return h[i][1]; }
    return null;
  }
  for (var k in h) { if (Object.prototype.hasOwnProperty.call(h, k) && k.toLowerCase() === name) return h[k]; }
  return null;
}

function __rx(text, pat, flags, group) {
  // Drop the global flag: String.match with /g/ drops capture groups.
  try { var m = String(text).match(new RegExp(pat, String(flags || '').replace('g', ''))); return m ? (m[group] != null ? m[group] : null) : null; }
  catch (e) { return null; }
}

var __SOURCE = "plugin:demo.server_version";
function __uuid() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
    var r = (Math.random() * 16) | 0; return (c === 'x' ? r : (r & 3) | 8).toString(16);
  });
}
function __finding(p) {
  p = p || {};
  // Same timestamp form the host's own producers use: epoch seconds.millis.
  var ms = Date.now(), now = Math.floor(ms / 1000) + '.' + ('00' + (ms % 1000)).slice(-3);
  var scheme = p.scheme || 'https', host = p.host || '', port = p.port || 0, path = p.path || '';
  if (p.url) {
    try {
      var m = String(p.url).match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^\/:?#]+)(?::(\d+))?([^?#]*)/);
      if (m) { scheme = m[1]; host = p.host || m[2]; port = p.port || (m[3] ? parseInt(m[3], 10) : (m[1] === 'https' ? 443 : 80)); path = m[4] || '/'; }
    } catch (e) {}
  }
  var rule = p.rule_id || 'plugin.finding';
  var ev = [];
  if (p.note != null && p.note !== '') ev.push({ note: String(p.note) });
  return {
    id: __uuid(), rule_id: rule, name: p.name || 'Finding',
    severity: p.severity || 'info', confidence: p.confidence || 'firm',
    scheme: scheme, host: String(host), port: port | 0, path: path || '/',
    insertion_point: p.insertion_point != null ? p.insertion_point : null,
    detail: p.detail != null ? String(p.detail) : (p.name || ''),
    evidence: ev, fingerprint: rule + '|' + host + ':' + (port | 0) + (path || '/'),
    status: 'open', first_seen: now, last_seen: now, source: __SOURCE,
  };
}

function __b64raw(s) {
  var B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var str = String(s).replace(/[^A-Za-z0-9+/]/g, ''), o = '', i = 0;
  while (i < str.length) {
    var rem = str.length - i;
    var a = B.indexOf(str.charAt(i++)), b = rem > 1 ? B.indexOf(str.charAt(i++)) : 0;
    var c = rem > 2 ? B.indexOf(str.charAt(i++)) : -1, d = rem > 3 ? B.indexOf(str.charAt(i++)) : -1;
    o += String.fromCharCode((a << 2) | (b >> 4));
    if (c >= 0) o += String.fromCharCode(((b & 15) << 4) | (c >> 2));
    if (d >= 0) o += String.fromCharCode(((c & 3) << 6) | d);
  }
  return o;
}
function __splitHead(raw) {
  var s = String(raw); var idx = s.indexOf('\r\n\r\n'); var blen = 4;
  if (idx < 0) { idx = s.indexOf('\n\n'); blen = 2; }
  if (idx < 0) return { head: s, body: '' };
  return { head: s.slice(0, idx), body: s.slice(idx + blen) };
}
function __headers(headLines) {
  var h = {};
  for (var i = 1; i < headLines.length; i++) {
    var line = headLines[i]; var c = line.indexOf(':'); if (c < 0) continue;
    h[line.slice(0, c).trim()] = line.slice(c + 1).trim();
  }
  return h;
}
function __parseReq(raw) {
  var sp = __splitHead(raw); var lines = sp.head.split(/\r?\n/);
  var first = (lines[0] || '').split(' ');
  var headers = __headers(lines);
  var host = headers.Host || headers.host || '';
  var path = first[1] || '/';
  return { method: first[0] || 'GET', path: path, host: host, url: (host ? 'http://' + host : '') + path, headers: headers, body: sp.body };
}
function __parseResp(raw) {
  var sp = __splitHead(raw); var lines = sp.head.split(/\r?\n/);
  var first = (lines[0] || '').split(' ');
  return { status: parseInt(first[1], 10) || 0, headers: __headers(lines), body: sp.body };
}
function __parseExchange(x) {
  if (x && (x.request_b64 != null || x.response_b64 != null)) {
    var request = __parseReq(x.request_b64 ? __b64raw(x.request_b64) : '');
    // The host also passes the connection metadata the raw bytes lack.
    if (x.host) {
      var port = x.port | 0, scheme = x.scheme || 'http';
      var dflt = (scheme === 'https' && port === 443) || (scheme === 'http' && port === 80) || !port;
      request.host = request.host || x.host;
      request.url = scheme + '://' + x.host + (dflt ? '' : ':' + port) + request.path;
    }
    return {
      request: request,
      response: __parseResp(x.response_b64 ? __b64raw(x.response_b64) : ''),
    };
  }
  if (x && x.request) return x;
  return { request: { method: '', url: '', host: '', path: '', headers: {}, body: '' }, response: { status: 0, headers: {}, body: '' } };
}

artemis.registerCheck({
  name: "demo.server_version",
  kind: "passive",
  description: "Detect a version number disclosed in the Server response header.",
  handler: (__ex) => {
    var exchange = __parseExchange(__ex);
    const serverHeader = __header(exchange.response.headers, "server");
    const match = __rx(serverHeader, "[0-9]", "", 0);
    if ((match != null && match !== '')) {
      artemis.addFinding(__finding({ rule_id: "demo.server_version", name: "Server version disclosure", severity: "low", confidence: "firm", url: exchange.request.url }));
    }
  },
});
