import fs from 'node:fs/promises';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { sleep } from '../src/walker.js';

const envNumber = (name, fallback) => {
  const value = Number(process.env[name]);
  return Number.isFinite(value) && value >= 0 ? value : fallback;
};

const workerId = envNumber('STRESS_WORKER_ID', 0);
const markCount = envNumber('STRESS_MARKS', 3);
const treeRoot = process.env.TREE_ROOT ?? '/tmp/fanotify-sla/tree';
const durationMs = envNumber('STRESS_DURATION_MS', 20_000);
const stormAtMs = envNumber('STRESS_STORM_AT_MS', 6_000);
const stormMs = envNumber('STRESS_STORM_MS', 1_500);
const highRiskPerWorker = envNumber('STRESS_HIGH_RISK_PER_WORKER', 24);
const operationsPerSecond = envNumber('STRESS_OPS_PER_SEC', 650);
const stormMultiplier = envNumber('STRESS_STORM_MULTIPLIER', 4);
const processOperationsPerSecond = envNumber('STRESS_PROCESS_OPS_PER_SEC', 6);

const riskyModes = [0o4755, 0o4777, 0o2755, 0o4750, 0o2775];
const markIndex = workerId % markCount;
const workerRoot = path.join(treeRoot, `mark-${markIndex}`, `worker-${workerId}`);
const riskDirectory = path.join(workerRoot, 'risk');
const poolDirectory = path.join(workerRoot, 'pool');
const churnDirectory = path.join(workerRoot, 'churn');

function report(message) {
  if (process.send) {
    process.send(message);
  } else {
    process.stdout.write(`${JSON.stringify(message)}\n`);
  }
}

async function ensureWorkspace() {
  await fs.mkdir(riskDirectory, { recursive: true });
  await fs.mkdir(poolDirectory, { recursive: true });
  await fs.mkdir(churnDirectory, { recursive: true });

  const riskPaths = [];
  for (let index = 0; index < highRiskPerWorker; index += 1) {
    const filePath = path.join(riskDirectory, `risk-${String(index).padStart(3, '0')}.dat`);
    await fs.writeFile(filePath, `risk-target-${workerId}-${index}\n`, 'utf8');
    await fs.chmod(filePath, riskyModes[index % riskyModes.length]);
    riskPaths.push(filePath);
  }

  for (let index = 0; index < 32; index += 1) {
    const filePath = path.join(poolDirectory, `pool-${String(index).padStart(2, '0')}.dat`);
    await fs.writeFile(filePath, `pool-${workerId}-${index}\n`, 'utf8');
    await fs.chmod(filePath, 0o644);
  }

  return riskPaths;
}

function runProcessPressure(filePath) {
  const result = spawnSync(
    process.execPath,
    ['-e', 'const fs=require("node:fs"); fs.lstatSync(process.argv[1]);', filePath],
    { encoding: 'utf8', timeout: 1_000, stdio: ['ignore', 'pipe', 'pipe'] },
  );
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(result.stderr?.trim() || `process pressure exited ${result.status}`);
  }
}

async function main() {
  const riskPaths = await ensureWorkspace();
  report({ type: 'worker-ready', workerId, markIndex, riskPaths });

  const startedAt = Date.now();
  const deadline = startedAt + durationMs;
  let nextOperationAt = startedAt;
  let operationCounter = 0;
  let operations = 0;
  let highRiskOperations = 0;
  let processOperations = 0;
  let errors = 0;
  let stormHighRiskOperations = 0;
  let inStorm = false;
  let lastProcessAt = 0;

  while (Date.now() < deadline) {
    const now = Date.now();
    const stormStart = startedAt + stormAtMs;
    const stormEnd = stormStart + stormMs;
    const storm = now >= stormStart && now < stormEnd;

    if (storm !== inStorm) {
      inStorm = storm;
      if (!storm) {
        report({
          type: 'storm-summary',
          workerId,
          highRiskOperations: stormHighRiskOperations,
        });
        stormHighRiskOperations = 0;
      }
    }

    const rate = storm ? operationsPerSecond * stormMultiplier : operationsPerSecond;
    const waitMilliseconds = nextOperationAt - Date.now();
    if (waitMilliseconds > 0) await sleep(waitMilliseconds);
    nextOperationAt += 1000 / rate;
    if (nextOperationAt < Date.now() - 100) nextOperationAt = Date.now();

    operationCounter += 1;
    operations += 1;
    const targetRiskPath = riskPaths[operationCounter % riskPaths.length];
    const poolPath = path.join(poolDirectory, `pool-${String(operationCounter % 32).padStart(2, '0')}.dat`);
    const churnA = path.join(churnDirectory, 'churn-a.dat');
    const churnB = path.join(churnDirectory, 'churn-b.dat');
    const generatedDirectory = path.join(churnDirectory, `dir-${operationCounter % 8}`);

    try {
      if (processOperationsPerSecond > 0 && Date.now() - lastProcessAt >= 1000 / processOperationsPerSecond) {
        runProcessPressure(targetRiskPath);
        processOperations += 1;
        lastProcessAt = Date.now();
      }

      const choice = Math.random();
      if (choice < 0.36) {
        const mode = riskyModes[operationCounter % riskyModes.length];
        await fs.chmod(targetRiskPath, mode);
        highRiskOperations += 1;
        if (inStorm) stormHighRiskOperations += 1;
      } else if (choice < 0.66) {
        await fs.writeFile(poolPath, `operation=${operationCounter} worker=${workerId}\n`, 'utf8');
      } else if (choice < 0.78) {
        await fs.chmod(poolPath, 0o644);
      } else if (choice < 0.90) {
        await fs.writeFile(churnA, `churn-${operationCounter}\n`, 'utf8');
        if (operationCounter % 2 === 0) {
          await fs.rename(churnA, churnB);
        }
      } else {
        await fs.mkdir(generatedDirectory, { recursive: true });
        await fs.writeFile(path.join(generatedDirectory, 'note.txt'), `${operationCounter}\n`, 'utf8');
      }
    } catch (error) {
      errors += 1;
      if (errors <= 5) {
        report({ type: 'worker-error', workerId, operationCounter, error: error?.message ?? String(error) });
      }
    }
  }

  for (const riskPath of riskPaths) {
    await fs.chmod(riskPath, 0o4755);
  }

  const summary = {
    type: 'worker-summary',
    workerId,
    markIndex,
    code: 0,
    operations,
    highRiskOperations,
    processOperations,
    errors,
    riskPathCount: riskPaths.length,
    durationMs: Date.now() - startedAt,
  };
  report(summary);
}

main().catch((error) => {
  report({ type: 'worker-fatal', workerId, error: error?.stack ?? String(error) });
  process.exitCode = 1;
});
