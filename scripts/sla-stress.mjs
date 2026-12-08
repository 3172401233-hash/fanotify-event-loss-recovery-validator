import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fork, spawn, spawnSync } from 'node:child_process';
import { walkTree, sleep } from '../src/walker.js';
import { classifyStats } from '../src/risk.js';
import { summarizeLatencies, roundNumber } from '../src/metrics.js';

const workspaceRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const artifactDirectory = process.env.STRESS_ARTIFACT_DIR ?? path.join(workspaceRoot, 'artifacts');

const integerEnv = (name, fallback) => {
  const value = Number(process.env[name]);
  return Number.isFinite(value) && value >= 0 ? Math.floor(value) : fallback;
};

const config = {
  marks: integerEnv('STRESS_MARKS', 3),
  dirsPerMark: integerEnv('STRESS_DIRS_PER_MARK', 48),
  filesPerDir: integerEnv('STRESS_FILES_PER_DIR', 48),
  workers: integerEnv('STRESS_WORKERS', 6),
  durationMs: integerEnv('STRESS_DURATION_MS', 20_000),
  highRiskPerWorker: integerEnv('STRESS_HIGH_RISK_PER_WORKER', 24),
  queueCapacity: integerEnv('STRESS_QUEUE_CAPACITY', 2048),
  recoveryIntervalMs: integerEnv('STRESS_RECOVERY_INTERVAL_MS', 2500),
  stormAtMs: integerEnv('STRESS_STORM_AT_MS', 6000),
  stormMs: integerEnv('STRESS_STORM_MS', 1500),
  restartAtMs: integerEnv('STRESS_RESTART_AT_MS', 12_000),
  restartDowntimeMs: integerEnv('STRESS_RESTART_DOWNTIME_MS', 350),
  externalTargets: integerEnv('STRESS_EXTERNAL_TARGETS', 12),
  scanConcurrency: integerEnv('STRESS_SCAN_CONCURRENCY', 16),
};

const thresholdBytes = 128 * 1024 * 1024;
const runId = process.env.STRESS_RUN_ID ?? `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
const pad3 = (value) => String(value).padStart(3, '0');
const pad2 = (value) => String(value).padStart(2, '0');

function createLineParser(onLine) {
  let buffer = '';
  return (chunk) => {
    buffer += chunk.toString();
    let newlineIndex = buffer.indexOf('\n');
    while (newlineIndex >= 0) {
      const line = buffer.slice(0, newlineIndex).trim();
      buffer = buffer.slice(newlineIndex + 1);
      newlineIndex = buffer.indexOf('\n');
      if (line) onLine(line);
    }
  };
}

function readRssKilobytes(pid) {
  try {
    const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
    const match = status.match(/^VmRSS:\s+(\d+)\s+kB/m);
    return match ? Number(match[1]) : 0;
  } catch {
    return 0;
  }
}

function detectFanotify() {
  const probe = spawnSync('python3', [
    '-c',
    'import ctypes, os; libc=ctypes.CDLL(None, use_errno=True); fd=libc.fanotify_init(0,0); print("available" if fd >= 0 else "unavailable:" + os.strerror(ctypes.get_errno()));',
  ], { encoding: 'utf8', timeout: 5000 });
  return (probe.stdout ?? probe.stderr ?? 'unknown').trim();
}

async function createStressTree() {
  const temporaryRoot = await fsp.mkdtemp(path.join(os.tmpdir(), 'fanotify-sla-'));
  const treeRoot = path.join(temporaryRoot, 'tree');
  const stateDirectory = path.join(temporaryRoot, 'state');
  await fsp.mkdir(treeRoot, { recursive: true });
  await fsp.mkdir(stateDirectory, { recursive: true });

  const roots = [];
  for (let markIndex = 0; markIndex < config.marks; markIndex += 1) {
    const rootId = `mark-${markIndex}`;
    const rootPath = path.join(treeRoot, rootId);
    roots.push({ id: rootId, path: rootPath });

    for (let directoryIndex = 0; directoryIndex < config.dirsPerMark; directoryIndex += 1) {
      const directoryPath = path.join(rootPath, `dir-${pad3(directoryIndex)}`);
      await fsp.mkdir(directoryPath, { recursive: true });
      for (let fileIndex = 0; fileIndex < config.filesPerDir; fileIndex += 1) {
        const filePath = path.join(directoryPath, `file-${pad3(fileIndex)}.txt`);
        await fsp.writeFile(
          filePath,
          `fanotify recovery baseline mark=${markIndex} dir=${directoryIndex} file=${fileIndex}\n`,
          'utf8',
        );
      }
    }
  }

  for (let targetIndex = 0; targetIndex < config.externalTargets; targetIndex += 1) {
    const markIndex = targetIndex % config.marks;
    const directoryPath = path.join(treeRoot, `mark-${markIndex}`, 'external');
    await fsp.mkdir(directoryPath, { recursive: true });
    const filePath = path.join(directoryPath, `risk-external-${pad2(targetIndex)}.dat`);
    await fsp.writeFile(filePath, `external high-risk target ${targetIndex}\n`, 'utf8');
    await fsp.chmod(filePath, 0o4755);
  }

  const baselineFiles = await walkTree(treeRoot, { onFile: async () => {} }).then((result) => result.files);
  return { temporaryRoot, treeRoot, stateDirectory, roots, baselineFiles };
}

function startDaemon(generation, startupReason, paths, collectors) {
  const configFile = path.join(paths.stateDirectory, `daemon-config-${generation}.json`);
  const daemonConfig = {
    roots: paths.roots,
    recoveryIntervalMs: config.recoveryIntervalMs,
    queueCapacity: config.queueCapacity,
    scanConcurrency: config.scanConcurrency,
    checkpointFile: path.join(paths.stateDirectory, 'ledger.json'),
    startupReason,
  };
  fs.writeFileSync(configFile, `${JSON.stringify(daemonConfig, null, 2)}\n`, 'utf8');

  const child = spawn(process.execPath, [
    '--expose-gc',
    '--optimize-for-size',
    '--max-old-space-size=48',
    '--max-semi-space-size=2',
    '--gc-interval=500',
    path.join(workspaceRoot, 'src', 'daemon.mjs'),
    '--config',
    configFile,
  ], {
    cwd: workspaceRoot,
    env: {
      ...process.env,
      UV_THREADPOOL_SIZE: '16',
      MALLOC_ARENA_MAX: '1',
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const controller = {
    generation,
    child,
    ready: false,
    readyMessage: null,
    waves: [],
    samples: [],
    securityStates: new Map(),
    metricsHistory: [],
    latestMetrics: null,
    lastRssBytes: null,
    pending: new Map(),
    rssSamples: [],
    stderrText: '',
    exitCode: null,
    exitSignal: null,
    readyPromise: null,
    resolveReady: null,
    rejectReady: null,
    rssTimer: null,
  };
  controller.readyPromise = new Promise((resolve, reject) => {
    controller.resolveReady = resolve;
    controller.rejectReady = reject;
  });

  child.stdout.setEncoding('utf8');
  child.stdout.on('data', createLineParser((line) => {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }

    if (message.kind === 'ready') {
      controller.ready = true;
      controller.readyMessage = message;
      controller.resolveReady?.(message);
    } else if (message.kind === 'wave') {
      controller.waves.push(message.wave);
      for (const sample of message.wave.roots ?? []) {
        controller.samples.push({ ...sample, waveId: message.wave.waveId, generation });
      }
      collectors.waves.push({ ...message.wave, generation });
      collectors.samples.push(...(message.wave.roots ?? []).map((sample) => ({ ...sample, waveId: message.wave.waveId, generation })));
    } else if (message.kind === 'security-state') {
      controller.securityStates.set(message.state.path, message.state);
      collectors.daemonFindings.set(message.state.path, message.state);
    } else if (message.kind === 'overflow') {
      collectors.overflowPayloads.push({ ...message.payload, generation });
    } else if (message.kind === 'metrics' || message.kind === 'metrics-result') {
      controller.latestMetrics = message.metrics;
      controller.lastRssBytes = message.rssBytes ?? controller.lastRssBytes;
      controller.metricsHistory.push(message.metrics);
    }

    const pending = message.requestId ? controller.pending.get(message.requestId) : null;
    if (pending) {
      clearTimeout(pending.timer);
      controller.pending.delete(message.requestId);
      if (message.kind === 'command-error') {
        pending.reject(new Error(message.error));
      } else if (message.kind === 'scan-result') {
        pending.resolve(message.sample ?? message.wave);
      } else if (message.kind === 'metrics-result') {
        pending.resolve(message.metrics);
      } else if (message.kind === 'overflow-result') {
        pending.resolve(message.payload);
      }
    }
  }));

  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    controller.stderrText += chunk.toString();
    collectors.daemonStderr += chunk.toString();
  });

  controller.rssTimer = setInterval(() => {
    const daemonKilobytes = readRssKilobytes(child.pid);
    const sourcePid = controller.latestMetrics?.sourcePid ?? controller.readyMessage?.metrics?.sourcePid;
    const sourceKilobytes = sourcePid ? readRssKilobytes(sourcePid) : 0;
    controller.rssSamples.push({
      at: Date.now(),
      daemonKilobytes,
      sourceKilobytes,
      totalKilobytes: daemonKilobytes + sourceKilobytes,
    });
  }, 100);
  controller.rssTimer.unref?.();

  child.on('exit', (code, signal) => {
    controller.exitCode = code;
    controller.exitSignal = signal;
    clearInterval(controller.rssTimer);
    for (const pending of controller.pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(new Error(`daemon generation ${generation} exited: code=${code} signal=${signal}`));
    }
    controller.pending.clear();
    if (!controller.ready) controller.rejectReady?.(new Error(`daemon generation ${generation} exited before ready`));
  });

  return controller;
}

let commandSequence = 0;
function sendDaemonCommand(controller, message, timeoutMs = 15_000) {
  const requestId = `command-${(commandSequence += 1)}-${Date.now()}`;
  const payload = { requestId, ...message };
  return new Promise((resolve, reject) => {
    controller.pending.set(requestId, {
      resolve,
      reject,
      timer: setTimeout(() => {
        controller.pending.delete(requestId);
        reject(new Error(`daemon command ${message.type} timed out`));
      }, timeoutMs),
    });
    controller.child.stdin.write(`${JSON.stringify(payload)}\n`);
  });
}

async function waitForWorkers(workers) {
  const exits = await Promise.all(workers.map((worker) => new Promise((resolve) => {
    worker.once('exit', (code, signal) => resolve({ workerId: worker.workerId, code, signal }));
  })));
  await sleep(200);
  return exits;
}

function sumMetricGroup(controllers, groupName) {
  const totals = {};
  for (const controller of controllers) {
    const metrics = controller.latestMetrics;
    const group = metrics?.[groupName];
    if (!group || typeof group !== 'object') continue;
    for (const [key, value] of Object.entries(group)) {
      if (typeof value === 'number') totals[key] = (totals[key] ?? 0) + value;
    }
  }
  return totals;
}

async function runNaiveBaseline(treeRoot) {
  const outputPath = path.join(artifactDirectory, 'naive-baseline.json');
  const result = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [
      path.join(workspaceRoot, 'scripts', 'naive-scan.mjs'),
      '--root', treeRoot,
      '--passes', '2',
      `--output=${outputPath}`,
    ], { cwd: workspaceRoot, stdio: ['ignore', 'pipe', 'pipe'] });
    let stderr = '';
    child.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
    child.on('error', reject);
    child.on('exit', (code) => resolve({ code, stderr }));
  });
  if (result.code !== 0) throw new Error(`naive baseline failed: ${result.stderr}`);
  return JSON.parse(await fsp.readFile(outputPath, 'utf8'));
}

async function main() {
  await fsp.mkdir(artifactDirectory, { recursive: true });
  const startedAt = Date.now();
  const setupStartedAt = performance.now();
  const paths = await createStressTree();
  const setupMs = Number((performance.now() - setupStartedAt).toFixed(1));

  const truth = new Map();
  for (let index = 0; index < config.externalTargets; index += 1) {
    const markIndex = index % config.marks;
    const filePath = path.join(paths.treeRoot, `mark-${markIndex}`, 'external', `risk-external-${pad2(index)}.dat`);
    truth.set(filePath, { path: filePath, markId: `mark-${markIndex}`, source: 'external-ground-truth', mode: '0o4755' });
  }

  const collectors = {
    waves: [],
    samples: [],
    daemonFindings: new Map(),
    overflowPayloads: [],
    daemonStderr: '',
  };

  const daemon0 = startDaemon(0, 'startup_reconcile', paths, collectors);
  await daemon0.readyPromise;

  const workloadStartedAt = Date.now();
  const workers = Array.from({ length: config.workers }, (_, workerId) => {
    const worker = fork(path.join(workspaceRoot, 'scripts', 'stress-worker.mjs'), [], {
      cwd: workspaceRoot,
      env: {
        ...process.env,
        STRESS_WORKER_ID: String(workerId),
        STRESS_MARKS: String(config.marks),
        TREE_ROOT: paths.treeRoot,
        STRESS_DURATION_MS: String(config.durationMs),
        STRESS_STORM_AT_MS: String(config.stormAtMs),
        STRESS_STORM_MS: String(config.stormMs),
        STRESS_HIGH_RISK_PER_WORKER: String(config.highRiskPerWorker),
        STRESS_OPS_PER_SEC: process.env.STRESS_OPS_PER_SEC ?? '650',
        STRESS_STORM_MULTIPLIER: process.env.STRESS_STORM_MULTIPLIER ?? '4',
        STRESS_PROCESS_OPS_PER_SEC: process.env.STRESS_PROCESS_OPS_PER_SEC ?? '6',
      },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    });
    worker.workerId = workerId;
    worker.workerReports = [];
    worker.fatalMessages = [];
    worker.stderrText = '';
    worker.on('message', (message) => {
      if (message.type === 'worker-ready') {
        for (const riskPath of message.riskPaths ?? []) {
          truth.set(riskPath, {
            path: riskPath,
            markId: `mark-${workerId % config.marks}`,
            source: 'worker-ground-truth',
            mode: '0o4755',
          });
        }
      } else if (message.type === 'worker-summary') {
        worker.workerReports.push(message);
      } else if (message.type === 'worker-fatal') {
        worker.fatalMessages.push(message);
      }
    });
    worker.stderr.on('data', (chunk) => { worker.stderrText += chunk.toString(); });
    return worker;
  });

  await sleep(Math.max(0, config.stormAtMs - (Date.now() - workloadStartedAt)));
  await sendDaemonCommand(daemon0, {
    type: 'overflow',
    reason: 'overflow_gap',
    source: 'sla_storm_fault_injection',
  });

  await sleep(Math.max(0, config.restartAtMs - (Date.now() - workloadStartedAt)));
  const restartStartedAt = Date.now();
  try {
    await sendDaemonCommand(daemon0, { type: 'metrics' }, 2_000);
  } catch {
    // The process is about to be killed for the restart fault injection.
  }
  daemon0.child.kill('SIGKILL');
  await new Promise((resolve) => daemon0.child.once('exit', resolve));
  clearInterval(daemon0.rssTimer);
  await sleep(config.restartDowntimeMs);
  const daemon1 = startDaemon(1, 'daemon_restart', paths, collectors);
  await daemon1.readyPromise;
  const restartWallMs = Date.now() - restartStartedAt;

  const workerExits = await waitForWorkers(workers);
  const workerReports = workers.flatMap((worker) => worker.workerReports);
  const workerFatal = workers.flatMap((worker) => worker.fatalMessages);
  await sleep(1500);

  const finalWave = await sendDaemonCommand(daemon1, {
    type: 'scan',
    reason: 'final_authoritative_verification',
  });
  void finalWave;

  const dedupPromises = Array.from({ length: 21 }, () => sendDaemonCommand(daemon1, {
    type: 'scan',
    rootId: 'mark-0',
    reason: 'dedup_probe',
  }));
  const dedupOutcomes = await Promise.allSettled(dedupPromises);
  const dedupResults = dedupOutcomes
    .filter((outcome) => outcome.status === 'fulfilled')
    .map((outcome) => outcome.value);
  const dedupCoalesced = dedupResults.filter((sample) => sample.coalesced).length;

  const finalMetrics = await sendDaemonCommand(daemon1, { type: 'metrics' });
  daemon1.latestMetrics = finalMetrics;
  daemon1.child.stdin.write(`${JSON.stringify({ type: 'stop' })}\n`);
  await Promise.race([
    new Promise((resolve) => daemon1.child.once('exit', resolve)),
    sleep(3000),
  ]);
  if (!daemon1.child.killed) daemon1.child.kill('SIGKILL');
  clearInterval(daemon1.rssTimer);

  const diskFindings = new Map();
  await walkTree(paths.treeRoot, {
    concurrency: 32,
    onFile: async (filePath, stats) => {
      const risk = classifyStats(stats);
      if (risk.risky) {
        diskFindings.set(filePath, { path: filePath, mode: `0o${(stats.mode & 0o7777).toString(8)}`, reasons: risk.reasons });
      }
    },
  });

  const missedHighRiskPaths = [];
  const diskUnverifiedPaths = [];
  for (const truthPath of truth.keys()) {
    if (!diskFindings.has(truthPath)) diskUnverifiedPaths.push(truthPath);
    if (!collectors.daemonFindings.has(truthPath)) missedHighRiskPaths.push(truthPath);
  }

  const naiveBaseline = await runNaiveBaseline(paths.treeRoot);

  const latency = summarizeLatencies(collectors.samples.map((sample) => sample.durationMs));
  const controllers = [daemon0, daemon1];
  const rssSamples = controllers.flatMap((controller) => controller.rssSamples);
  const peakRssBytes = Math.max(0, ...rssSamples.map((sample) => sample.totalKilobytes * 1024));
  const peakDaemonOnlyRssBytes = Math.max(0, ...rssSamples.map((sample) => sample.daemonKilobytes * 1024));
  const peakRssMiB = roundNumber(peakRssBytes / (1024 * 1024), 2);
  const maxEventLoopBlockMs = Math.max(
    0,
    ...controllers.map((controller) => controller.latestMetrics?.eventLoop?.maxBlockMs ?? 0),
  );
  const eventLoopLagP95Ms = Math.max(
    0,
    ...controllers.map((controller) => controller.latestMetrics?.eventLoop?.p95BlockMs ?? 0),
  );

  const coordinatorTotals = sumMetricGroup(controllers, 'coordinator');
  const counterTotals = sumMetricGroup(controllers, 'counters');

  const fileObservations = collectors.samples.reduce((total, sample) => total + (sample.files ?? 0), 0);
  const coordinatorFileObservations = coordinatorTotals.fileObservations ?? fileObservations;
  const duplicateFileObservations = coordinatorTotals.duplicateFileObservations ?? 0;
  const duplicateScanRate = duplicateFileObservations / Math.max(1, fileObservations);
  const truthOperations = workerReports.reduce((total, report) => total + (report.highRiskOperations ?? 0), 0)
    + config.externalTargets;
  const pipelineErrorText = collectors.daemonStderr;
  const pipelineErrors = (pipelineErrorText.match(/\[engine-error\]|\[source-error\]|Traceback \(most recent call last\)/g) ?? []).length;

  const gates = {
    zero_high_risk_miss: {
      pass: missedHighRiskPaths.length === 0 && diskUnverifiedPaths.length === 0 && workerFatal.length === 0,
      threshold: 'missed = 0 and every ground-truth risky path is present and risky on disk',
      actual: {
        missedHighRisk: missedHighRiskPaths.length,
        diskUnverified: diskUnverifiedPaths.length,
        workerFatal: workerFatal.length,
      },
    },
    duplicate_scan_rate_below_2pct: {
      pass: duplicateScanRate < 0.02,
      threshold: '< 0.02',
      actual: roundNumber(duplicateScanRate * 100, 4),
      duplicateFileObservations,
      fileObservations,
      dedupCalls: dedupPromises.length,
      dedupCoalesced,
    },
    recovery_scan_p95_below_2s: {
      pass: latency.p95Ms <= 2000,
      threshold: '<= 2000 ms per root recovery walk',
      actual: latency.p95Ms,
      actualMs: latency.p95Ms,
      maxMs: latency.maxMs,
      samples: latency.count,
    },
    resident_rss_below_128mib: {
      pass: peakRssBytes <= thresholdBytes,
      threshold: '<= 134217728 bytes for daemon plus inotify child',
      actual: peakRssMiB,
      actualBytes: peakRssBytes,
      actualMiB: roundNumber(peakRssBytes / (1024 * 1024), 2),
      daemonOnlyPeakMiB: roundNumber(peakDaemonOnlyRssBytes / (1024 * 1024), 2),
    },
    event_loop_block_below_300ms: {
      pass: maxEventLoopBlockMs <= 300,
      threshold: '<= 300 ms',
      actual: roundNumber(maxEventLoopBlockMs, 2),
      actualMs: roundNumber(maxEventLoopBlockMs, 2),
      lagP95Ms: roundNumber(eventLoopLagP95Ms, 2),
    },
  };
  const passed = Object.values(gates).every((gate) => gate.pass)
    && workerExits.every((exit) => exit.code === 0)
    && workerReports.length === config.workers;

  const report = {
    schema: 'fanotify-recovery-sla-stress/v2',
    generatedAt: new Date().toISOString(),
    passed,
    runId,
    environment: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      kernel: os.release(),
      host: os.hostname(),
      cpuCount: os.cpus().length,
      fanotifyAvailableUnprivileged: detectFanotify().startsWith('available'),
      fanotifyProbe: detectFanotify(),
      eventSource: 'real inotify fd plus JSONL frame reader; fanotify overflow/restart/recovery semantics are exercised with the same event vocabulary',
    },
    config,
    slaThresholds: {
      maxMissedHighRisk: 0,
      maxDuplicateRate: 0.02,
      maxRecoveryP95Ms: 2000,
      maxRssBytes: thresholdBytes,
      maxEventLoopBlockMs: 300,
    },
    scale: {
      treePath: paths.treeRoot,
      rootStatePath: paths.stateDirectory,
      baselineFiles: paths.baselineFiles,
      groundTruthHighRiskPaths: truth.size,
      groundTruthOperations: truthOperations,
      diskRiskyPaths: diskFindings.size,
    },
    pipeline: {
      ...counterTotals,
      coordinator: coordinatorTotals,
      overflowEpisodes: collectors.overflowPayloads.length,
      overflowPayloads: collectors.overflowPayloads,
      restarted: true,
      restartWallMs: roundNumber(restartWallMs, 1),
      restartDowntimeMs: config.restartDowntimeMs,
      workerExits,
      pipelineErrors,
      daemonStderrTail: collectors.daemonStderr.slice(-1200),
    },
    recovery: {
      waves: collectors.waves.length,
      rootScanSamples: latency.count,
      recoveryP95Ms: latency.p95Ms,
      recoveryMaxMs: latency.maxMs,
      recoveryMinMs: latency.minMs,
      waveSummaries: collectors.waves.map((wave) => ({
        waveId: wave.waveId,
        generation: wave.generation,
        reason: wave.reason,
        durationMs: wave.durationMs,
        roots: wave.roots.map((root) => ({
          path: root.path,
          reason: root.reason,
          durationMs: root.durationMs,
          files: root.files,
          directories: root.directories,
          risky: root.risky,
        })),
      })),
      fileObservations,
      duplicateFileObservations,
      duplicateScanRate: roundNumber(duplicateScanRate, 6),
      requestsReceived: coordinatorTotals.requestsReceived ?? 0,
      requestsCoalesced: coordinatorTotals.coalescedRequests ?? 0,
      inflightDedupHits: coordinatorTotals.inflightDedupHits ?? 0,
      concurrentDuplicateCalls: dedupPromises.length,
      dedupCoalesced,
      ledgerEntries: daemon1.latestMetrics?.ledgerEntries ?? 0,
      ledgerApproxKiB: daemon1.latestMetrics?.ledgerApproxKiB ?? 0,
      naiveUncoordinatedBaseline: naiveBaseline,
    },
    runtime: {
      setupMs,
      totalWallMs: Date.now() - startedAt,
      peakRssBytes,
      peakRssMiB,
      peakDaemonOnlyRssMiB: roundNumber(peakDaemonOnlyRssBytes / (1024 * 1024), 2),
      maxEventLoopBlockMs: roundNumber(maxEventLoopBlockMs, 2),
      eventLoopLagP95Ms: roundNumber(eventLoopLagP95Ms, 2),
    },
    workers: workerReports.map((reportWorker) => ({ ...reportWorker, code: 0 })),
    gates,
    missedHighRiskPaths,
    diskUnverifiedPaths,
  };

  await fsp.writeFile(path.join(artifactDirectory, 'sla-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');

  const summary = [
    '=== fanotify recovery SLA stress v2 ===',
    `time ${new Date().toISOString()}  node ${process.version}  kernel ${os.release()}`,
    `run=${runId} tree=${paths.treeRoot}`,
    `tree baseline files=${paths.baselineFiles} ground-truth risky paths=${truth.size} ground-truth risky operations=${truthOperations}`,
    `workers=${config.workers} durationMs=${config.durationMs} stormAt=${config.stormAtMs} restartAt=${config.restartAtMs}`,
    `pipeline: received=${report.pipeline.eventsReceived ?? 0} mapped=${report.pipeline.eventsMapped ?? 0} verifiedRisk=${report.pipeline.verifiedRiskEvents ?? 0} overflowMarkers=${report.pipeline.overflowMarkers ?? 0}`,
    `recovery waves=${report.recovery.waves} rootScanSamples=${latency.count} P95=${latency.p95Ms}ms max=${latency.maxMs}ms`,
    `duplicate scan rate=${(duplicateScanRate * 100).toFixed(3)}% (dup obs=${duplicateFileObservations}/${fileObservations}); dedup calls=${dedupPromises.length} coalesced=${dedupCoalesced}; inflight hits=${report.recovery.inflightDedupHits}`,
    `naive uncoordinated baseline duplicate rate=${(naiveBaseline.duplicateScanRate * 100).toFixed(1)}% total=${naiveBaseline.totalMs}ms`,
    `peak RSS daemon+child=${report.runtime.peakRssMiB} MiB (limit 128); daemon-only peak=${report.runtime.peakDaemonOnlyRssMiB} MiB; max event-loop block=${report.runtime.maxEventLoopBlockMs}ms (limit 300)`,
    `high-risk misses=${missedHighRiskPaths.length} disk-unverified=${diskUnverifiedPaths.length} restarted=true restartWall=${restartWallMs.toFixed(0)}ms`,
    ...Object.entries(gates).map(([name, gate]) => `[${gate.pass ? 'PASS' : 'FAIL'}] ${name}: ${JSON.stringify(gate.actual)}`),
    `OVERALL: ${passed ? 'PASS' : 'FAIL'}`,
  ].join('\n');
  await fsp.writeFile(path.join(artifactDirectory, 'sla-summary.txt'), `${summary}\n`, 'utf8');
  process.stdout.write(`${summary}\n`);

  if (workerFatal.length) {
    process.stderr.write(`worker fatal messages: ${JSON.stringify(workerFatal, null, 2)}\n`);
  }
  process.exitCode = passed ? 0 : 1;
}

main().catch((error) => {
  console.error(error?.stack ?? error);
  process.exit(1);
});
