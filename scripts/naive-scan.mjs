import path from 'node:path';
import { walkTree } from '../src/walker.js';

function parseArguments(argv) {
  const roots = [];
  let passes = 2;
  let outputPath = null;
  for (const argument of argv) {
    if (argument.startsWith('--root=')) {
      roots.push(argument.slice('--root='.length));
    } else if (argument === '--root') {
      // The next argv value is handled by the caller-style loop below.
    } else if (argument.startsWith('--passes=')) {
      passes = Number(argument.slice('--passes='.length)) || passes;
    } else if (argument.startsWith('--output=')) {
      outputPath = argument.slice('--output='.length);
    }
  }

  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === '--root' && argv[index + 1]) roots.push(argv[index + 1]);
  }
  return { roots: roots.map((root) => path.resolve(root)), passes, outputPath };
}

async function main() {
  const { roots, passes, outputPath } = parseArguments(process.argv.slice(2));
  if (!roots.length) throw new Error('at least one --root is required');

  const startedAt = performance.now();
  const passCounts = [];
  let totalObservations = 0;

  for (let pass = 0; pass < passes; pass += 1) {
    let passFiles = 0;
    for (const root of roots) {
      const result = await walkTree(root, {
        concurrency: 32,
        onFile: async () => {
          passFiles += 1;
          totalObservations += 1;
        },
      });
      passFiles = result.files;
    }
    passCounts.push(passFiles);
  }

  const uniqueObservations = passCounts[0] ?? 0;
  const duplicateObservations = Math.max(0, totalObservations - uniqueObservations);
  const report = {
    schema: 'naive-uncoordinated-scan/v1',
    generatedAt: new Date().toISOString(),
    roots,
    passes,
    totalMs: Number((performance.now() - startedAt).toFixed(2)),
    passCounts,
    fileObservations: totalObservations,
    uniqueFileObservations: uniqueObservations,
    duplicateFileObservations: duplicateObservations,
    duplicateScanRate: Number((duplicateObservations / Math.max(1, totalObservations)).toFixed(6)),
  };

  const output = `${JSON.stringify(report, null, 2)}\n`;
  if (outputPath) {
    const { writeFile } = await import('node:fs/promises');
    await writeFile(outputPath, output, 'utf8');
  }
  process.stdout.write(output);
}

main().catch((error) => {
  console.error(error?.stack ?? error);
  process.exit(1);
});
