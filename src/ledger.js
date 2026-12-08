import fs from 'node:fs/promises';

export class ScanLedger {
  constructor() {
    this.entries = new Map();
  }

  upsert(filePath, stats, metadata = {}) {
    const previous = this.entries.get(filePath);
    const entry = {
      path: filePath,
      dev: stats.dev,
      ino: stats.ino,
      mode: stats.mode,
      uid: stats.uid,
      gid: stats.gid,
      size: stats.size,
      mtimeMs: Math.round(stats.mtimeMs),
      verifiedAt: new Date().toISOString(),
      rootId: metadata.rootId ?? previous?.rootId ?? null,
      generation: metadata.generation ?? previous?.generation ?? null,
    };
    this.entries.set(filePath, entry);
    return !previous || previous.mode !== entry.mode || previous.mtimeMs !== entry.mtimeMs;
  }

  remove(filePath) {
    return this.entries.delete(filePath);
  }

  get(filePath) {
    return this.entries.get(filePath);
  }

  get size() {
    return this.entries.size;
  }

  approxBytes() {
    let total = 0;
    for (const entry of this.entries.values()) {
      total += JSON.stringify(entry).length + 16;
    }
    return total;
  }

  async save(filePath) {
    if (!filePath) return;
    const payload = {
      schema: 'fanotify-recovery-ledger/v1',
      savedAt: new Date().toISOString(),
      entries: [...this.entries.values()],
    };
    await fs.writeFile(filePath, `${JSON.stringify(payload)}\n`, 'utf8');
  }

  static async load(filePath) {
    const ledger = new ScanLedger();
    try {
      const payload = JSON.parse(await fs.readFile(filePath, 'utf8'));
      for (const entry of payload.entries ?? []) {
        ledger.entries.set(entry.path, entry);
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    return ledger;
  }
}
