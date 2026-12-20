#!/usr/bin/env node
// Minimal, zero-dependency WebSocket client that connects *through* an HTTP
// forward proxy — exactly how a browser reaches a `ws://` endpoint through
// Quiver's intercepting proxy. It speaks the forward-proxy style Quiver's plain
// path accepts: an absolute-form `GET http://host:port/path` request carrying
// the WebSocket upgrade headers (the same shape `curl --proxy` uses for plain
// HTTP, just with Upgrade/Connection set). The playground uses it to give the
// proxy real WebSocket traffic so the ws.* tools (proxy.ws_frames and the
// intercept.ws_* family) have something to page through, pause, forward, drop.
//
//   node ws-probe.js <proxyHost> <proxyPort> <labHost> <labPort> <wsPath> <msg> <waitMs>
//
// It sends one masked text frame, waits up to <waitMs> for the echo (which may
// never arrive if the frame was dropped under interception), then exits 0. It
// never hangs: the wait is bounded and every exit path logs a one-line reason.
'use strict';
const net = require('net');
const crypto = require('crypto');

const proxyHost = process.argv[2] || '127.0.0.1';
const proxyPort = Number(process.argv[3] || 0);
const labHost   = process.argv[4] || '127.0.0.1';
const labPort   = Number(process.argv[5] || 4000);
// Accept the path with or without a leading slash: callers on Git Bash / MSYS
// pass it slash-less ("ws-echo") so the shell doesn't mangle "/ws-echo" into a
// Windows path. Normalise it back to an absolute path here.
let wsPath      = process.argv[6] || 'ws-echo';
if (!wsPath.startsWith('/')) wsPath = '/' + wsPath;
const msg       = process.argv[7] || 'hello-from-quiver-playground';
const waitMs    = Number(process.argv[8] || 4000);

function log(s) { process.stderr.write(`[ws-probe] ${s}\n`); }

function maskedTextFrame(text) {
  const payload = Buffer.from(text, 'utf8');
  const key = crypto.randomBytes(4);
  const n = payload.length; // demo messages are always < 126 bytes
  const frame = Buffer.alloc(2 + 4 + n);
  frame[0] = 0x81;          // FIN + text opcode
  frame[1] = 0x80 | n;      // MASK bit + length
  key.copy(frame, 2);
  for (let i = 0; i < n; i++) frame[6 + i] = payload[i] ^ key[i & 3];
  return frame;
}

// Pull the text payload of the first data frame off the front of buf, or null
// if none is complete yet (server frames are unmasked).
function firstServerText(buf) {
  let off = 0;
  while (off + 2 <= buf.length) {
    const opcode = buf[off] & 0x0f;
    const masked = (buf[off + 1] & 0x80) !== 0;
    let len = buf[off + 1] & 0x7f;
    let hdr = 2;
    if (len === 126) { if (off + 4 > buf.length) return null; len = buf.readUInt16BE(off + 2); hdr = 4; }
    else if (len === 127) { if (off + 10 > buf.length) return null; len = Number(buf.readBigUInt64BE(off + 2)); hdr = 10; }
    const maskLen = masked ? 4 : 0;
    if (off + hdr + maskLen + len > buf.length) return null;
    const body = buf.slice(off + hdr + maskLen, off + hdr + maskLen + len);
    if (opcode === 0x1 || opcode === 0x2) return body.toString('utf8');
    off += hdr + maskLen + len; // control frame (ping/pong/close) — skip
  }
  return null;
}

const sock = net.connect(proxyPort, proxyHost);
let stage = 'upgrade';
let buf = Buffer.alloc(0);
let done = false;
const finish = (code, why) => {
  if (done) return; done = true;
  if (why) log(why);
  try { sock.destroy(); } catch (_) {}
  process.exit(code);
};
const timer = setTimeout(() => finish(0, `no echo within ${waitMs}ms (expected if dropped) — exiting`), waitMs + 2000);
timer.unref();

sock.on('error', (e) => finish(0, `socket error: ${e.message}`));
sock.on('close', () => finish(0, 'connection closed'));

sock.on('connect', () => {
  const key = crypto.randomBytes(16).toString('base64');
  // Absolute-form target — the forward-proxy convention Quiver's plain path parses.
  sock.write(
    `GET http://${labHost}:${labPort}${wsPath} HTTP/1.1\r\n` +
    `Host: ${labHost}:${labPort}\r\n` +
    `Upgrade: websocket\r\nConnection: Upgrade\r\n` +
    `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`
  );
});

sock.on('data', (chunk) => {
  buf = Buffer.concat([buf, chunk]);
  if (stage === 'upgrade') {
    const i = buf.indexOf('\r\n\r\n');
    if (i < 0) return;
    const head = buf.slice(0, i).toString();
    if (!/ 101 /.test(head)) return finish(0, `upgrade failed: ${head.split('\r\n')[0]}`);
    buf = buf.slice(i + 4);
    stage = 'ws';
    log(`upgraded — sending "${msg}"`);
    sock.write(maskedTextFrame(msg));
  }
  if (stage === 'ws') {
    const text = firstServerText(buf);
    if (text !== null) finish(0, `echo received: "${text}"`);
  }
});
