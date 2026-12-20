// Exposed Path Probe (example plugin)
// Tier A (sandboxed QuickJS) Artemis plugin. See manifest.toml for capabilities.


function __get(o, path) {
  if (o == null) return null;
  var parts = String(path).split('.'), cur = o;
  for (var i = 0; i < parts.length; i++) { if (cur == null) return null; cur = cur[parts[i]]; }
  return cur === undefined ? null : cur;
}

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

var __SOURCE = "plugin:demo.robots_probe";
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

function __send(req) {
  var raw = String(req.raw == null ? '' : req.raw).replace(/\r?\n/g, '\r\n');
  if (raw.indexOf('\r\n\r\n') < 0) raw = raw.replace(/(\r\n)?$/, '\r\n\r\n');
  var r = artemis.send({ scheme: req.scheme, host: String(req.host), port: req.port, raw_b64: __b64enc(raw) }) || {};
  var text = r.raw_b64 != null ? __b64dec(r.raw_b64) : '';
  var resp = __parseResp(text);
  if (r.status != null) resp.status = r.status;
  resp.raw = text;
  resp.latency_ms = r.latency_ms != null ? r.latency_ms : 0;
  return resp;
}

artemis.registerCheck({
  name: "demo.robots_probe",
  kind: "active",
  description: "Probe /robots.txt on the target and report when it is readable.",
  handler: (target) => {
    const text = `GET /robots.txt HTTP/1.1
Host: ${target.host}
Connection: close

`;
    const response = __send({ scheme: target.scheme, host: target.host, port: (Number(target.port) || 443), raw: text });
    if ((String(__get(response, "status")) === String(200))) {
      artemis.addFinding(__finding({ rule_id: "demo.robots_probe", name: "Readable /robots.txt", severity: "info", confidence: "firm", url: target.baseUrl }));
    }
  },
});
