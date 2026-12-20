#!/usr/bin/env node
// A minimal, dependency-free Tier B (subprocess) plugin for Artemis.
//
// It speaks the line-delimited JSON-RPC 2.0 protocol from
// `artemis-plugins-api` over stdin/stdout:
//   * On `activate`, it registers one tool, `echo.reverse`, then answers the
//     activate request (activate-complete).
//   * On a host -> guest `call_tool` for `echo.reverse`, it returns the input
//     string reversed.
// Any other inbound line (e.g. the host's response to our register_tool
// request) is ignored.

'use strict';

const readline = require('readline');

function write(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

const rl = readline.createInterface({ input: process.stdin });

rl.on('line', (line) => {
  const text = line.trim();
  if (!text) return;

  let msg;
  try {
    msg = JSON.parse(text);
  } catch (e) {
    return; // ignore non-JSON noise
  }

  // Only act on requests (they carry a `method`); ignore responses.
  if (typeof msg.method !== 'string') return;

  switch (msg.method) {
    case 'activate': {
      // Register our tool during activation...
      write({
        jsonrpc: '2.0',
        id: 1001,
        method: 'register_tool',
        params: {
          name: 'echo.reverse',
          description: 'Reverse the characters of an input string',
          schema: {
            type: 'object',
            properties: { input: { type: 'string' } },
            required: ['input'],
          },
          tier: 'low',
        },
      });
      // ...then signal activate-complete by answering the activate request.
      write({ jsonrpc: '2.0', id: msg.id, result: { ok: true } });
      break;
    }

    case 'call_tool': {
      const name = msg.params && msg.params.name;
      const args = (msg.params && msg.params.args) || {};
      if (name === 'echo.reverse') {
        const input = String(args.input == null ? '' : args.input);
        const reversed = Array.from(input).reverse().join('');
        write({ jsonrpc: '2.0', id: msg.id, result: { output: reversed } });
      } else {
        write({
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32601, message: 'unknown tool: ' + name },
        });
      }
      break;
    }

    default:
      // Unknown host request: reply with a method-not-found error if it
      // expected a response.
      if (msg.id != null) {
        write({
          jsonrpc: '2.0',
          id: msg.id,
          error: { code: -32601, message: 'method not found: ' + msg.method },
        });
      }
  }
});
