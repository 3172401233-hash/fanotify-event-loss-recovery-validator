import fs from 'node:fs/promises';
import path from 'node:path';

export const sleep = (milliseconds) =>
  new Promise((resolve) => setTimeout(resolve, milliseconds));

export async function walkTree(root, options = {}) {
  const rootPath = path.resolve(root);
  const concurrency = Math.max(1, options.concurrency ?? 16);
  const yieldEvery = Math.max(1, options.yieldEvery ?? 128);
  const signal = options.signal;
  const filePaths = [];
  let directories = 0;
  let skipped = 0;

  async function visitDirectory(directoryPath) {
    directories += 1;
    const directory = await fs.opendir(directoryPath, { bufferSize: 8192 });
    try {
      for await (const entry of directory) {
        signal?.throwIfAborted?.();
        const fullPath = path.join(directoryPath, entry.name);
        if (entry.isDirectory()) {
          await visitDirectory(fullPath);
        } else if (entry.isFile()) {
          filePaths.push(fullPath);
        }
      }
    } finally {
      await directory.close().catch(() => {});
    }
  }

  await visitDirectory(rootPath);

  let cursor = 0;
  let processed = 0;
  const workerCount = Math.min(concurrency, Math.max(1, filePaths.length));

  async function processWorker() {
    while (cursor < filePaths.length) {
      const filePath = filePaths[cursor];
      cursor += 1;
      try {
        const stats = await fs.lstat(filePath);
        processed += 1;
        if (processed % yieldEvery === 0) {
          await new Promise((resolve) => setImmediate(resolve));
        }
        await options.onFile?.(filePath, stats);
      } catch (error) {
        if (error?.code === 'ENOENT') {
          skipped += 1;
          continue;
        }
        throw error;
      }
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => processWorker()));

  return {
    root: rootPath,
    files: filePaths.length,
    processed,
    directories,
    skipped,
  };
}

export async function countTreeFiles(root) {
  const result = await walkTree(root, { onFile: async () => {} });
  return result.files;
}
