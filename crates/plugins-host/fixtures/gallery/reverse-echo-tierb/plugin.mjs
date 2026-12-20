#!/usr/bin/env node
// Reverse Echo (Tier B) (Tier B subprocess example plugin).
//
// Dependency-free. Speaks line-delimited JSON-RPC 2.0 over stdin/stdout, the
// same protocol as artemis-plugins-api. It reuses the Tier A handler logic
// via the `artemis` shim below.
//
// Tier B runs with your full user privileges and is NOT sandboxed. Enable
// subprocess plugins in Artemis only for code you trust. Prefer Tier A
// (sandboxed QuickJS) for anything untrusted.
//
// On macOS/Linux make it executable before loading:  chmod +x plugin.mjs
// (Windows hosts launch it through the node interpreter named on the #! line.)
'use strict';

import { readSync } from 'node:fs';

// ---- synchronous line reader over fd 0 ------------------------------------
let __buf = '';
const __chunk = Buffer.alloc(65536);
function readLineSync() {
  for (;;) {
    const nl = __buf.indexOf('\n');
    if (nl >= 0) {
      const line = __buf.slice(0, nl);
      __buf = __buf.slice(nl + 1);
      return line;
    }
    let n = 0;
    try {
      n = readSync(0, __chunk, 0, __chunk.length, null);
    } catch (e) {
      if (e && e.code === 'EAGAIN') { continue; }
      if (e && e.code === 'EOF') { return null; }
      throw e;
    }
    if (n === 0) return __buf.length ? (() => { const l = __buf; __buf = ''; return l; })() : null;
    __buf += __chunk.toString('utf8', 0, n);
  }
}

function write(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

// ---- guest→host synchronous call ------------------------------------------
let __rpcId = 1000;
const __pendingHostRequests = [];
function hostCall(method, params) {
  const id = ++__rpcId;
  write({ jsonrpc: '2.0', id, method, params });
  for (;;) {
    const line = readLineSync();
    if (line == null) throw new Error('host closed stdin during ' + method);
    const t = line.trim();
    if (!t) continue;
    let msg;
    try { msg = JSON.parse(t); } catch (e) { continue; }
    if (typeof msg.method === 'string') { __pendingHostRequests.push(msg); continue; }
    if (msg.id === id) {
      if (msg.error) throw new Error(method + ': ' + (msg.error.message || 'host error'));
      return msg.result;
    }
  }
}

// ---- the artemis shim (mirrors the Tier A facade) -------------------------
const __tools = {};
const __checks = {};
const artemis = {
  registerTool(spec) {
    if (!spec || typeof spec.name !== 'string' || typeof spec.handler !== 'function')
      throw new Error('registerTool requires {name, handler}');
    __tools[spec.name] = spec;
  },
  registerCheck(spec) {
    if (!spec || typeof spec.name !== 'string') throw new Error('registerCheck requires {name, kind}');
    __checks[spec.name] = spec;
  },
  send(req) { return hostCall('send', { request: req }); },
  callTool(name, args) { return hostCall('call_tool', { name, args: args === undefined ? null : args }); },
  addFinding(finding) { return hostCall('add_finding', { finding }); },
};

// ==== generated plugin (reused verbatim from the Tier A build) =============
artemis.registerTool({
  name: "demo.reverse_tierb",
  description: "Reverse the characters of the input string.",
  tier: "low",
  schema: {"type":"object","properties":{"input":{"type":"string","description":"The string to reverse."}},"required":["input"]},
  handler: (args) => {
    const reverse = String(args.input).split('').reverse().join('');
    return reverse;
  },
});

// ===========================================================================

function registerAll() {
  let rid = 2000;
  for (const name in __tools) {
    const s = __tools[name];
    write({ jsonrpc: '2.0', id: ++rid, method: 'register_tool',
      params: { name: s.name, description: s.description || '', schema: s.schema || {}, tier: s.tier || 'low' } });
  }
  for (const name in __checks) {
    const s = __checks[name];
    write({ jsonrpc: '2.0', id: ++rid, method: 'register_check',
      params: { name: s.name, kind: s.kind || 'passive', description: s.description || '' } });
  }
}

function handle(msg) {
  switch (msg.method) {
    case 'activate':
      registerAll();
      write({ jsonrpc: '2.0', id: msg.id, result: { ok: true } });
      return;
    case 'call_tool': {
      const name = msg.params && msg.params.name;
      const args = (msg.params && msg.params.args) || {};
      const tool = __tools[name];
      if (!tool) { write({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'unknown tool: ' + name } }); return; }
      try { const r = tool.handler(args); write({ jsonrpc: '2.0', id: msg.id, result: r === undefined ? null : r }); }
      catch (e) { write({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: String(e && e.message || e) } }); }
      return;
    }
    case 'run_check': {
      // The host runs one registered check: params = { name, kind, input }.
      // A passive check's input is the recorded exchange (base64 raw bytes +
      // scheme/host/port); an active check's is the target being scanned.
      // Checks report by filing findings through artemis.addFinding.
      const name = msg.params && msg.params.name;
      const check = __checks[name];
      if (!check || !check.handler) { write({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'unknown check: ' + name } }); return; }
      try { const r = check.handler((msg.params && msg.params.input) || {}); write({ jsonrpc: '2.0', id: msg.id, result: r === undefined ? null : r }); }
      catch (e) { write({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message: String(e && e.message || e) } }); }
      return;
    }
    case 'inspect_exchange': {
      // Legacy whole-plugin passive hook: run every passive check over one
      // exchange. Current hosts send run_check per check instead.
      const ex = msg.params || {};
      for (const name in __checks) {
        const c = __checks[name];
        if ((c.kind || 'passive') !== 'passive' || !c.handler) continue;
        try { c.handler(ex); } catch (e) { /* a failing check must not crash the plugin */ }
      }
      if (msg.id != null) write({ jsonrpc: '2.0', id: msg.id, result: { ok: true } });
      return;
    }
    default:
      if (msg.id != null) write({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'method not found: ' + msg.method } });
  }
}

// ---- main loop ------------------------------------------------------------
for (;;) {
  let msg = __pendingHostRequests.shift();
  if (!msg) {
    const line = readLineSync();
    if (line == null) break;
    const t = line.trim();
    if (!t) continue;
    try { msg = JSON.parse(t); } catch (e) { continue; }
  }
  if (typeof msg.method !== 'string') continue;
  handle(msg);
}
