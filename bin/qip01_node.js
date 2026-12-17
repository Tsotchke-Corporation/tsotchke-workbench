#!/usr/bin/env node
'use strict';

/**
 * Standalone QIP-01 Network Node Daemon (Relay or Verifiable Compute Provider)
 *
 * Usage:
 *   node bin/qip01_node.js --role relay --port 0 --host 127.0.0.1
 *   node bin/qip01_node.js --role provider --port 0 --host 127.0.0.1
 *
 * Prints a single JSON readiness line to stdout:
 *   {"ready":true,"pid":12345,"role":"relay","host":"127.0.0.1","port":54321,"idHex":"..."}
 */

const { Qip01WireDaemon } = require('../src/qip01_wire_daemon');
const { planJob, executeAndBuildCard } = require('../src/card');

const args = process.argv.slice(2);
function getArg(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] !== undefined ? args[idx + 1] : fallback;
}

const role = getArg('--role', 'provider');
const host = getArg('--host', '127.0.0.1');
const port = Number(getArg('--port', '0'));

(async () => {
  const daemon = new Qip01WireDaemon({
    role,
    onAppMessage: role === 'provider'
      ? async (req) => {
          const planned = planJob(req.jobInput);
          const card = executeAndBuildCard(planned);
          return { providerPid: process.pid, card };
        }
      : null,
  });

  const info = await daemon.start(port, host);
  process.stdout.write(`${JSON.stringify({ ready: true, pid: process.pid, ...info })}\n`);

  const shutdown = async () => {
    await daemon.stop();
    process.exit(0);
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
})().catch((err) => {
  process.stderr.write(`qip01_node fatal: ${err.message}\n`);
  process.exit(1);
});
