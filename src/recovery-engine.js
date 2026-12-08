import { EventEmitter } from 'node:events';
import fs from 'node:fs/promises';
import path from 'node:path';
import { FanotifyRecoveryValidator, EventType } from './fanotify-recovery.js';
import { ScanCoordinator } from './scan-coordinator.js';
import { ScanLedger } from './ledger.js';
import { InotifySource } from './inotify-source.js';
import { classifyStats, formatMode } from './risk.js';
import { percentile } from './metrics.js';
import { sleep } from './walker.js';

const IN_ACCESS = 0x00000001;
const IN_MODIFY = 0x00000002;
const IN_ATTRIB = 0x00000004;
const IN_CLOSE_WRITE = 0x00000008;
const IN_CLOSE_NOWRITE = 0x00000010;
const IN_OPEN = 0x00000020;
const IN_MOVED_FROM = 0x00000040;
const IN_MOVED_TO = 0x00000080;
const IN_CREATE = 0x00000100;
const IN_DELETE = 0x00000200;
const IN_DELETE_SELF = 0x00000400;
const IN_MOVE_SELF = 0x00000800;
const IN_Q_OVERFLOW = 0x00004000;
const IN_ISDIR = 0x40000000;

export class RecoveryEngine extends EventEmitter {
  constructor(options = {}) {
    super();
    this.roots = (options.roots ?? []).map((root) =>
      typeof root === 'string' ? { id: root, path: root } : root,
    );
    this.recoveryIntervalMs = options.recoveryIntervalMs ?? 2500;
    this.queueCapacity = options.queueCapacity ?? 2048;
    this.checkpointFile = options.checkpointFile ?? null;
    this.scanConcurrency = options.scanConcurrency ?? 16;
    this.verificationConcurrency = options.verificationConcurrency ?? 8;

    this.validator = new FanotifyRecoveryValidator();
    for (const root of this.roots) {
      this.validator.addMark({ id: root.id, path: path.resolve(root.path) });
    }

    this.ledger = new ScanLedger();
    this.coordinator = new ScanCoordinator({
      roots: this.roots,
      ledger: this.ledger,
      concurrency: this.scanConcurrency,
    });

    this.securityState = new Map();
    this.counters = {
      eventsReceived: 0,
      eventsMapped: 0,
      verifiedRiskEvents: 0,
      overflowMarkers: 0,
      recoveryWaves: 0,
      sourceRestarts: 0,
      verificationQueued: 0,
    };
    this.sequenceCounters = new Map();
    this.generation = 0;
    this.waveId = 0;
    this.started = false;
    this.stopped = false;
    this.source = null;
    this.sourceFactory = options.sourceFactory ?? null;
    this.recoveryTimer = null;
    this.lagTimer = null;
    this.lagSamples = [];
    this.maxEventLoopBlockMs = 0;
    this.lastLagAt = performance.now();
    this.verifyQueue = [];
    this.pendingVerificationPaths = new Set();
    this.activeVerificationPaths = new Set();
    this.activeVerifications = 0;

    this.coordinator.on('risk', (finding) => {
      this.recordSecurityState({ ...finding, risky: true, source: 'recovery_scan' });
    });
  }

  rootForPath(filePath) {
    if (!filePath) return this.roots[0] ?? null;
    const absolute = path.resolve(filePath);
    let best = null;
    for (const root of this.roots) {
      const rootPath = path.resolve(root.path);
      if (absolute === rootPath || absolute.startsWith(`${rootPath}${path.sep}`)) {
        if (!best || rootPath.length > path.resolve(best.path).length) best = root;
      }
    }
    return best;
  }

  nextSequence(markId) {
    const key = `${markId}@${this.generation}`;
    const next = (this.sequenceCounters.get(key) ?? 0) + 1;
    this.sequenceCounters.set(key, next);
    return next;
  }

  recordSecurityState(state) {
    const previous = this.securityState.get(state.path);
    const record = {
      ...previous,
      ...state,
      firstSeenAt: previous?.firstSeenAt ?? state.observedAt ?? state.lastSeenAt ?? new Date().toISOString(),
      lastSeenAt: state.lastSeenAt ?? state.observedAt ?? new Date().toISOString(),
    };
    this.securityState.set(state.path, record);
    if (state.risky && !previous?.risky) {
      this.emit('security-state', record);
    }
    return record;
  }

  startLagMonitor() {
    this.lastLagAt = performance.now();
    this.lagTimer = setInterval(() => {
      const now = performance.now();
      const blockMs = Math.max(0, now - this.lastLagAt - 100);
      this.lastLagAt = now;
      this.lagSamples.push(blockMs);
      this.maxEventLoopBlockMs = Math.max(this.maxEventLoopBlockMs, blockMs);
    }, 100);
  }

  startRecoveryTimer() {
    if (this.recoveryIntervalMs <= 0) return;
    this.recoveryTimer = setInterval(() => {
      this.runRecoveryWave('periodic_reconcile').catch((error) => this.emit('error', error));
    }, this.recoveryIntervalMs);
  }

  async startEventSource() {
    if (this.source) await this.stopEventSource();
    this.source = this.sourceFactory ? this.sourceFactory(this.roots) : new InotifySource(this.roots);
    this.source.on('event', (event) => this.handleSourceEvent(event));
    this.source.on('overflow', (event) => this.handleSourceOverflow(event));
    this.source.on('stderr', (text) => this.emit('source-stderr', text));
    this.source.on('error', (error) => this.emit('source-error', error));
    await this.source.start();
  }

  async start(options = {}) {
    if (this.started) return;
    this.started = true;
    this.startLagMonitor();
    this.startRecoveryTimer();
    await this.startEventSource();
    await this.runRecoveryWave(options.reason ?? 'startup_reconcile');
  }

  mapInotifyEvent(event) {
    const mask = Number(event.mask ?? 0);
    const isDirectory = Boolean(event.isDir || (mask & IN_ISDIR));
    const targetPath = event.path;

    if (mask & IN_MOVED_FROM) {
      return { type: EventType.RENAME, path: targetPath, from: targetPath, isDir: isDirectory, verify: false };
    }
    if (mask & IN_MOVED_TO) {
      return { type: EventType.RENAME, path: targetPath, to: targetPath, isDir: isDirectory, verify: true };
    }
    if (mask & IN_DELETE) {
      return isDirectory
        ? { type: EventType.DELETE_DIR, path: targetPath, isDir: true, verify: false }
        : { type: 'file_delete', path: targetPath, verify: false };
    }
    if (mask & IN_ATTRIB) {
      return { type: EventType.PERM, path: targetPath, verify: true };
    }
    if (mask & (IN_CREATE | IN_CLOSE_WRITE)) {
      return { type: EventType.PERM, path: targetPath, verify: false };
    }
    if (mask & (IN_MODIFY | IN_OPEN | IN_ACCESS | IN_CLOSE_NOWRITE)) {
      return { type: EventType.PERM, path: targetPath, verify: false };
    }
    if (mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
      return { type: EventType.DELETE_DIR, path: targetPath, isDir: isDirectory, verify: false };
    }
    return null;
  }

  handleSourceEvent(event) {
    this.counters.eventsReceived += 1;
    const root = this.rootForPath(event.path);
    const markId = root?.id ?? 'global';
    const mapped = this.mapInotifyEvent(event);
    if (!mapped) return;

    this.counters.eventsMapped += 1;
    const sequence = this.nextSequence(markId);
    this.validator.ingest([
      {
        seq: sequence,
        markId,
        type: mapped.type,
        path: mapped.path,
        ...(mapped.from ? { from: mapped.from } : {}),
        ...(mapped.to ? { to: mapped.to } : {}),
        ...(mapped.isDir ? { isDir: true } : {}),
      },
    ]);

    if (mapped.verify && mapped.path) this.verifyPath(mapped.path, { source: 'inotify' });
    if (mapped.type === EventType.DELETE_DIR && root) {
      this.runRecoveryWave('directory_deleted').catch((error) => this.emit('error', error));
    }
  }

  handleSourceOverflow(event) {
    this.injectOverflow({ source: 'kernel_inotify_overflow', raw: event });
  }

  verifyPath(filePath, metadata = {}) {
    if (!filePath || this.pendingVerificationPaths.has(filePath) || this.activeVerificationPaths.has(filePath)) {
      return;
    }
    this.pendingVerificationPaths.add(filePath);
    this.counters.verificationQueued += 1;
    this.verifyQueue.push({ filePath, metadata });
    this.pumpVerifications();
  }

  async pumpVerifications() {
    while (this.activeVerifications < this.verificationConcurrency && this.verifyQueue.length) {
      if (this.coordinator.inflight.size > 0) break;
      const job = this.verifyQueue.shift();
      this.pendingVerificationPaths.delete(job.filePath);
      this.activeVerifications += 1;
      this.activeVerificationPaths.add(job.filePath);
      this.verifyOne(job).finally(() => {
        this.activeVerifications -= 1;
        this.activeVerificationPaths.delete(job.filePath);
        this.pumpVerifications();
      });
    }
  }

  async verifyOne({ filePath, metadata }) {
    try {
      const stats = await fs.lstat(filePath);
      const risk = classifyStats(stats);
      if (risk.risky) this.counters.verifiedRiskEvents += 1;
      this.recordSecurityState({
        path: filePath,
        mode: formatMode(stats.mode),
        reasons: risk.reasons,
        risky: risk.risky,
        missing: false,
        source: metadata.source ?? 'event',
        lastSeenAt: new Date().toISOString(),
      });
      if (!risk.risky) this.ledger.upsert(filePath, stats);
    } catch (error) {
      if (error?.code === 'ENOENT') {
        this.ledger.remove(filePath);
        this.recordSecurityState({
          path: filePath,
          risky: false,
          missing: true,
          source: metadata.source ?? 'event',
          lastSeenAt: new Date().toISOString(),
        });
        return;
      }
      this.emit('error', error);
    }
  }

  injectOverflow(options = {}) {
    const markIds = options.markId ? [options.markId] : this.roots.map((root) => root.id);
    this.counters.overflowMarkers += markIds.length;
    for (const markId of markIds) {
      this.validator.ingest([
        { seq: this.nextSequence(markId), markId, type: EventType.OVERFLOW },
      ]);
    }

    const payload = {
      at: new Date().toISOString(),
      generation: this.generation,
      source: options.source ?? 'fault_injection',
      markIds,
      markerCount: markIds.length,
      queueCapacity: this.queueCapacity,
    };
    this.emit('overflow', payload);
    this.runRecoveryWave(options.reason ?? 'overflow_gap').catch((error) => this.emit('error', error));
    return payload;
  }

  async runRecoveryWave(reason = 'periodic_reconcile') {
    this.counters.recoveryWaves += 1;
    this.waveId += 1;
    const waveId = this.waveId;
    const startedAt = performance.now();
    const startedAtIso = new Date().toISOString();
    const roots = await Promise.all(
      this.roots.map((root) => this.coordinator.requestScan(root.id, { reason })),
    );
    const wave = {
      waveId,
      reason,
      startedAt: startedAtIso,
      durationMs: Number((performance.now() - startedAt).toFixed(3)),
      roots: roots.map((root) => ({ ...root })),
    };
    this.emit('wave', wave);
    if (this.checkpointFile) {
      await this.ledger.save(this.checkpointFile).catch((error) => this.emit('error', error));
    }
    this.pumpVerifications();
    if (typeof globalThis.gc === 'function') globalThis.gc();
    return wave;
  }

  async stopEventSource() {
    if (!this.source) return;
    const source = this.source;
    this.source = null;
    await source.stop().catch(() => {});
  }

  async restart(options = {}) {
    this.generation += 1;
    this.counters.sourceRestarts += 1;
    this.validator.restart();
    for (const root of this.roots) {
      this.validator.addMark({ id: root.id, path: path.resolve(root.path) });
    }
    await this.stopEventSource();
    if (options.downtimeMs) await sleep(options.downtimeMs);
    this.lagSamples = [];
    this.maxEventLoopBlockMs = 0;
    await this.startEventSource();
    this.emit('restart', { generation: this.generation, at: new Date().toISOString() });
    return this.runRecoveryWave(options.reason ?? 'daemon_restart');
  }

  getMetrics(options = {}) {
    const coordinatorMetrics = this.coordinator.getMetrics();
    if (!options.includeSamples) delete coordinatorMetrics.rootSamples;
    return {
      generation: this.generation,
      counters: { ...this.counters },
      coordinator: coordinatorMetrics,
      ledgerEntries: this.ledger.size,
      ledgerApproxKiB: Number((this.ledger.approxBytes() / 1024).toFixed(1)),
      securityStateEntries: this.securityState.size,
      activeRiskyPaths: [...this.securityState.values()].filter((state) => state.risky).length,
      eventLoop: {
        sampleCount: this.lagSamples.length,
        maxBlockMs: Number(this.maxEventLoopBlockMs.toFixed(3)),
        p95BlockMs: Number(percentile(this.lagSamples, 0.95).toFixed(3)),
      },
      sourcePid: this.source?.pid ?? null,
    };
  }

  async stop() {
    if (this.stopped) return;
    this.stopped = true;
    clearInterval(this.recoveryTimer);
    clearInterval(this.lagTimer);
    await this.stopEventSource();
    if (this.checkpointFile) await this.ledger.save(this.checkpointFile).catch(() => {});
  }
}
