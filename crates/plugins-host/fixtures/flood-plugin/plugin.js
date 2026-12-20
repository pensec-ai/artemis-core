#!/usr/bin/env node
// Tier B fixture for the guest->host concurrency-cap test.
//
// On `activate` it fires a burst of concurrent `call_tool` requests at the host
// (far more than the host's in-flight cap) and THEN answers activate. The
// test's HostServices.call_tool records the peak concurrency it observes; the
// host's semaphore must keep that peak at or below the cap, rejecting the
// overflow with a "busy" error rather than spawning unbounded work.
'use strict';

const readline = require('readline');

function write(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

const BURST = 96; // >> the host's MAX_INFLIGHT_GUEST_REQUESTS cap.

const rl = readline.createInterface({ input: process.stdin });

rl.on('line', (line) => {
  const text = line.trim();
  if (!text) return;
  let msg;
  try {
    msg = JSON.parse(text);
  } catch (e) {
    return;
  }
  if (typeof msg.method !== 'string') return;

  if (msg.method === 'activate') {
    // Fire the burst of guest->host call_tool requests...
    for (let i = 0; i < BURST; i++) {
      write({
        jsonrpc: '2.0',
        id: 1000 + i,
        method: 'call_tool',
        params: { name: 'slow.op', args: {} },
      });
    }
    // ...then complete activation.
    write({ jsonrpc: '2.0', id: msg.id, result: { ok: true } });
  }
});
