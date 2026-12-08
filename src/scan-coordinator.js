import { EventEmitter } from 'node:events';
import path from 'node:path';
import { classifyStats, formatMode } from './risk.js';
import { walkTree } from './walker.js';

export class ScanCoordinator extends EventEmitter {
  constructor(options = {}) {
    super();
    this.roots = options.roots ?? [];
    this.ledger = options.ledger ?? null;
    this.concurrency = options.concurrency ?? 16;
    this.inflight = new Map();
    this.metrics = {
      requestsReceived: 0,
      coalescedRequests: 0,
      inflightDedupHits: 0,
      walksStarted: 0,
      fileObservations: 0,
      duplicateFileObservations: 0,
      rootSamples: [],
    };
  }

  resolveRoot(rootOrId) {
    if (!rootOrId) return this.roots[0];
    if (typeof rootOrId !== 'string') return rootOrId;
    const byId = this.roots.find((root) => root.id === rootOrId);
    if (byId) return byId;
    const absolute = path.resolve(rootOrId);
    const byPath = this.roots.find((root) => path.resolve(root.path) === absolute);
    return byPath ?? { id: rootOrId, path: rootOrId };
  }

  requestScan(rootOrId, options = {}) {
    this.metrics.requestsReceived += 1;
    const root = this.resolveRoot(rootOrId);
    const key = root.id ?? path.resolve(root.path);
    const existing = this.inflight.get(key);

    if (existing) {
      this.metrics.inflightDedupHits += 1;
      this.metrics.coalescedRequests += 1;
      return existing.then((sample) => ({ ...sample, coalesced: true }));
    }

    const promise = this.executeScan(root, options).finally(() => {
      this.inflight.delete(key);
    });
    this.inflight.set(key, promise);
    return promise;
  }

  async executeScan(root, options) {
    this.metrics.walksStarted += 1;
    const startedAt = performance.now();
    let riskyCount = 0;

    const walk = await walkTree(root.path, {
      concurrency: this.concurrency,
      onFile: async (filePath, stats) => {
        this.metrics.fileObservations += 1;
        const risk = classifyStats(stats);
        this.ledger?.upsert?.(filePath, stats, { rootId: root.id });
        if (risk.risky) {
          riskyCount += 1;
          const finding = {
            path: filePath,
            rootId: root.id,
            mode: formatMode(stats.mode),
            reasons: risk.reasons,
            observedAt: new Date().toISOString(),
          };
          this.emit('risk', finding);
        }
      },
    });

    const sample = {
      rootId: root.id,
      path: path.resolve(root.path),
      reason: options.reason ?? 'manual',
      startedAt: new Date().toISOString(),
      durationMs: Number((performance.now() - startedAt).toFixed(3)),
      files: walk.files,
      directories: walk.directories,
      skipped: walk.skipped,
      risky: riskyCount,
      coalesced: false,
    };
    this.metrics.rootSamples.push(sample);
    this.emit('sample', sample);
    return sample;
  }

  getMetrics() {
    return {
      ...this.metrics,
      rootSamples: this.metrics.rootSamples.map((sample) => ({ ...sample })),
    };
  }
}
