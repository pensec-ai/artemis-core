#!/usr/bin/env node
// Hostile Tier B fixture for the stdout line-cap test.
//
// Instead of speaking the protocol, it floods stdout with a single enormous
// line that never ends in a newline. A naive line reader would buffer it all
// and OOM the host; the host's capped reader must instead error out and tear
// the plugin down. The process stays alive so that teardown is the host
// killing it, not a self-exit.
'use strict';

// 4 MiB with no newline — comfortably past the host's 1 MiB per-line cap.
const chunk = 'X'.repeat(64 * 1024);
for (let i = 0; i < 64; i++) {
  process.stdout.write(chunk);
}

// Stay alive; let the host reap us after it trips the line cap.
setInterval(() => {}, 1000);
