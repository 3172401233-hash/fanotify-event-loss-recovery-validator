import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { ScanCoordinator } from '../src/scan-coordinator.js';
import { ScanLedger } from '../src/ledger.js';
import { RecoveryEngine } from '../src/recovery-engine.js';
import { InotifySource } from '../src/inotify-source.js';
import { classifyMode, formatMode } from '../src/risk.js';

async function temporaryDirectory(prefix) {
  return fs.mkdtemp(path.join(os.tmpdir(), prefix));
}

async function waitFor(predicate, timeoutMs = 3_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error('timed out waiting for condition');
}

class FakeSource extends EventEmitter {
  async start() {}

  async stop() {}

  get pid() {
    return null;
  }
}

test('risk classifier recognizes setuid, setgid and world-writable modes', () => {
  assert.deepEqual(classifyMode(0o1004755).reasons, ['setuid']);
  assert.deepEqual(classifyMode(0o102755).reasons, ['setgid']);
  assert.deepEqual(classifyMode(0o100777).reasons, ['world_writable']);
  assert.equal(classifyMode(0o100644).risky, false);
  assert.equal(formatMode(0o4755), '0o4755');
});

test('ScanCoordinator coalesces concurrent scans for one root', async () => {
  const directory = await temporaryDirectory('uid69609-coordinator-');
  try {
    for (let index = 0; index < 50; index += 1) {
      await fs.writeFile(path.join(directory, `file-${index}.txt`), 'data');
    }

    const coordinator = new ScanCoordinator({
      roots: [{ id: 'root-1', path: directory }],
      ledger: new ScanLedger(),
      concurrency: 4,
    });

    const [leader, follower] = await Promise.all([
      coordinator.requestScan('root-1', { reason: 'test' }),
      coordinator.requestScan('root-1', { reason: 'test' }),
    ]);

    assert.equal(coordinator.metrics.requestsReceived, 2);
    assert.equal(coordinator.metrics.inflightDedupHits, 1);
    assert.equal(coordinator.metrics.walksStarted, 1);
    assert.equal(leader.files, 50);
    assert.equal(follower.files, 50);
    assert.equal(leader.coalesced, false);
    assert.equal(follower.coalesced, true);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('RecoveryEngine reconciles disk risk, overflow and restart epoch', async (t) => {
  const directory = await temporaryDirectory('uid69609-engine-');
  t.after(async () => {
    await fs.rm(directory, { recursive: true, force: true });
  });

  const riskyPath = path.join(directory, 'risk.bin');
  const normalPath = path.join(directory, 'normal.txt');
  await fs.writeFile(riskyPath, 'high-risk');
  await fs.chmod(riskyPath, 0o4755);
  await fs.writeFile(normalPath, 'normal');

  const engine = new RecoveryEngine({
    roots: [{ id: 'mark-0', path: directory }],
    recoveryIntervalMs: 0,
    checkpointFile: path.join(directory, 'ledger.json'),
    scanConcurrency: 4,
    verificationConcurrency: 2,
  });
  t.after(async () => {
    await engine.stop().catch(() => {});
  });
  engine.sourceFactory = () => new FakeSource();

  await engine.start({ reason: 'test-startup' });
  assert.equal(engine.securityState.get(riskyPath)?.risky, true);
  assert.notEqual(engine.securityState.get(normalPath)?.risky, true);

  engine.handleSourceEvent({ path: riskyPath, mask: 0x4, cookie: 1, isDir: false });
  await waitFor(() => engine.counters.verifiedRiskEvents > 0);

  const overflow = engine.injectOverflow({ source: 'test-overflow' });
  assert.equal(overflow.markerCount, 1);
  await waitFor(() => engine.counters.recoveryWaves >= 2);

  await engine.restart({ reason: 'test-daemon-restart' });
  assert.equal(engine.generation, 1);
  assert.equal(engine.validator.marks.get('mark-0').valid, true);
  assert.equal(engine.securityState.get(riskyPath)?.risky, true);

  await engine.stop();
});

test('InotifySource receives a real chmod event', async (t) => {
  const directory = await temporaryDirectory('uid69609-inotify-');
  const source = new InotifySource([directory]);
  const events = [];
  source.on('event', (event) => events.push(event));
  t.after(async () => {
    await source.stop().catch(() => {});
    await fs.rm(directory, { recursive: true, force: true });
  });

  await source.start();
  const filePath = path.join(directory, 'permission.txt');
  await fs.writeFile(filePath, 'permission change');
  await fs.chmod(filePath, 0o4755);

  await waitFor(
    () => events.some((event) => event.path === filePath && (Number(event.mask) & 0x4) !== 0),
    5_000,
  );
});
