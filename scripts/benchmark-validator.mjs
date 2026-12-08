import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FanotifyRecoveryValidator } from '../src/fanotify-recovery.js';
import { percentile, roundNumber } from '../src/metrics.js';

const workspaceRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const eventCount = Number(process.argv[2] ?? 120_000);
const analyzeIterations = Number(process.argv[3] ?? 20);
const markCount = 12;
const overflowEvery = 1_000;

const validator = new FanotifyRecoveryValidator();
for (let markIndex = 0; markIndex < markCount; markIndex += 1) {
  validator.addMark({ id: `m${markIndex}`, path: `/data/mark-${markIndex}` });
}

const ingestStartedAt = performance.now();
let overflowMarkers = 0;
for (let index = 0; index < eventCount; index += 1) {
  if (index % overflowEvery === 0) {
    const markId = `m${index % markCount}`;
    validator.ingest([{ seq: index, markId, type: 'overflow' }]);
    overflowMarkers += 1;
  }
  const markId = `m${index % markCount}`;
  validator.ingest([
    {
      seq: index + 1,
      markId,
      type: 'perm',
      path: `/data/mark-${index % markCount}/file-${index}.txt`,
    },
  ]);
}
const ingestMs = Number((performance.now() - ingestStartedAt).toFixed(3));

globalThis.gc?.();
const memory = process.memoryUsage();

const durations = [];
let report;
for (let iteration = 0; iteration < analyzeIterations; iteration += 1) {
  const startedAt = performance.now();
  report = validator.analyze();
  durations.push(Number((performance.now() - startedAt).toFixed(4)));
}

const sortedDurations = [...durations].sort((left, right) => left - right);
const p50 = percentile(sortedDurations, 0.5);
const p95 = percentile(sortedDurations, 0.95);
const max = sortedDurations.at(-1) ?? 0;
const heapUsedMiB = roundNumber(memory.heapUsed / (1024 * 1024), 2);

const benchmarkReport = {
  schema: 'fanotify-validator-benchmark/v2',
  generatedAt: new Date().toISOString(),
  node: process.version,
  platform: process.platform,
  kernel: os.release(),
  config: { eventCount, markCount, overflowMarkers, analyzeIterations, overflowEvery },
  ingest: {
    ms: ingestMs,
    eventsPerSecond: Math.round((eventCount + overflowMarkers) / (ingestMs / 1000)),
  },
  analyze: {
    calls: analyzeIterations,
    p50Ms: roundNumber(p50, 3),
    p95Ms: roundNumber(p95, 3),
    maxMs: roundNumber(max, 3),
    minMs: roundNumber(sortedDurations[0] ?? 0, 3),
    missingRanges: report.missingRanges.length,
    recoveryActions: report.recoveryActions.length,
    rescanDirs: report.rescanDirs.length,
  },
  memory: {
    rssMiB: roundNumber(memory.rss / (1024 * 1024), 2),
    heapUsedMiB,
    heapTotalMiB: roundNumber(memory.heapTotal / (1024 * 1024), 2),
    externalMiB: roundNumber(memory.external / (1024 * 1024), 2),
  },
  gates: {
    analyzeP95Under1000Ms: p95 <= 1000,
    retainedHeapUnder64MiB: heapUsedMiB <= 64,
    overflowRecoveryComplete: report.missingRanges.length === overflowMarkers,
  },
  passed: p95 <= 1000 && heapUsedMiB <= 64 && report.missingRanges.length === overflowMarkers,
};

const outputPath = path.join(workspaceRoot, 'artifacts', 'benchmark-report.json');
await fs.mkdir(path.dirname(outputPath), { recursive: true });
await fs.writeFile(outputPath, `${JSON.stringify(benchmarkReport, null, 2)}\n`, 'utf8');
process.stdout.write(`${JSON.stringify(benchmarkReport, null, 2)}\n`);
if (!benchmarkReport.passed) process.exitCode = 1;
