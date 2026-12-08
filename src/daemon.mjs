import fs from 'node:fs';
import { RecoveryEngine } from './recovery-engine.js';

const configPath = process.argv[2] === '--config' ? process.argv[3] : process.env.DAEMON_CONFIG;
if (!configPath) {
  process.stderr.write('missing --config <path>\n');
  process.exit(2);
}

const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
const engine = new RecoveryEngine(config);
let stopping = false;

function writeMessage(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

engine.on('wave', (wave) => writeMessage({ kind: 'wave', wave }));
engine.on('overflow', (payload) => writeMessage({ kind: 'overflow', payload }));
engine.on('security-state', (state) => {
  if (state.risky) writeMessage({ kind: 'security-state', state });
});
engine.on('source-stderr', (text) => {
  process.stderr.write(`[inotify] ${text}`);
});
engine.on('source-error', (error) => {
  process.stderr.write(`[source-error] ${error?.stack ?? error}\n`);
});
engine.on('error', (error) => {
  process.stderr.write(`[engine-error] ${error?.stack ?? error}\n`);
});

const metricsTimer = setInterval(() => {
  writeMessage({
    kind: 'metrics',
    at: new Date().toISOString(),
    pid: process.pid,
    rssBytes: process.memoryUsage().rss,
    metrics: engine.getMetrics(),
  });
}, 500);
metricsTimer.unref?.();

async function shutdown(code = 0) {
  if (stopping) return;
  stopping = true;
  clearInterval(metricsTimer);
  writeMessage({
    kind: 'stopping',
    at: new Date().toISOString(),
    pid: process.pid,
    rssBytes: process.memoryUsage().rss,
    metrics: engine.getMetrics(),
  });
  await engine.stop();
  process.exit(code);
}

process.stdin.setEncoding('utf8');
let stdinBuffer = '';
process.stdin.on('data', (chunk) => {
  stdinBuffer += chunk;
  let newlineIndex = stdinBuffer.indexOf('\n');
  while (newlineIndex >= 0) {
    const line = stdinBuffer.slice(0, newlineIndex).trim();
    stdinBuffer = stdinBuffer.slice(newlineIndex + 1);
    newlineIndex = stdinBuffer.indexOf('\n');
    if (!line) continue;

    let message;
    try {
      message = JSON.parse(line);
    } catch {
      continue;
    }

    handleCommand(message).catch((error) => {
      writeMessage({
        kind: 'command-error',
        requestId: message.requestId ?? null,
        error: error?.message ?? String(error),
      });
    });
  }
});

async function handleCommand(message) {
  if (message.type === 'scan') {
    if (message.rootId) {
      const sample = await engine.coordinator.requestScan(message.rootId, {
        reason: message.reason ?? 'manual',
      });
      writeMessage({ kind: 'scan-result', requestId: message.requestId ?? null, sample });
      return;
    }
    const wave = await engine.runRecoveryWave(message.reason ?? 'manual');
    writeMessage({ kind: 'scan-result', requestId: message.requestId ?? null, wave });
    return;
  }
  if (message.type === 'overflow') {
    const payload = engine.injectOverflow(message);
    writeMessage({ kind: 'overflow-result', requestId: message.requestId ?? null, payload });
    return;
  }
  if (message.type === 'metrics') {
    writeMessage({
      kind: 'metrics-result',
      requestId: message.requestId ?? null,
      pid: process.pid,
      rssBytes: process.memoryUsage().rss,
      metrics: engine.getMetrics({ includeSamples: true }),
    });
    return;
  }
  if (message.type === 'stop') {
    await shutdown(0);
  }
}

process.on('SIGTERM', () => {
  shutdown(0).catch((error) => {
    process.stderr.write(`${error?.stack ?? error}\n`);
    process.exit(1);
  });
});
process.on('SIGINT', () => {
  shutdown(0).catch(() => process.exit(1));
});

await engine.start({ reason: config.startupReason ?? 'startup_reconcile' });
writeMessage({
  kind: 'ready',
  at: new Date().toISOString(),
  pid: process.pid,
  rssBytes: process.memoryUsage().rss,
  metrics: engine.getMetrics(),
});
