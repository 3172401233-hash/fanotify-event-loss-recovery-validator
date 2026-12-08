/**
 * Simulated fanotify event-loss recovery validator.
 *
 * This module NEVER listens to the real filesystem. It consumes a synthetic
 * event queue (marks, permission events, renames, directory deletions,
 * FAN_Q_OVERFLOW-style overflow markers and mark invalidations) and computes:
 *   - missing event ranges per mark (sequence gaps around overflows)
 *   - directories that must be rescanned
 *   - files that were missed by the scanner
 *   - erroneous (invalid) marks
 *   - recovery actions (rescan / full rescan / re-establish mark)
 *
 * It also models kernel event merging and daemon restarts (fanotify marks do
 * not survive a restart, so every mark must be re-established and a full
 * rescan performed).
 */

export const EventType = Object.freeze({
  PERM: 'perm',
  RENAME: 'rename',
  DELETE_DIR: 'delete_dir',
  OVERFLOW: 'overflow',
  INVALIDATE: 'invalidate',
});

const dirname = (p) => {
  const idx = p.lastIndexOf('/');
  return idx <= 0 ? '/' : p.slice(0, idx);
};

const isPrefixDir = (ancestor, p) =>
  ancestor === p || p.startsWith(ancestor.endsWith('/') ? ancestor : `${ancestor}/`);

/**
 * Merge consecutive identical events, mirroring how the kernel coalesces
 * duplicate fanotify events in the queue. Overflow and invalidate markers
 * are structural boundaries and are never merged.
 */
export function mergeQueue(events) {
  const merged = [];
  for (const event of events) {
    const prev = merged[merged.length - 1];
    const mergeable =
      event.type !== EventType.OVERFLOW && event.type !== EventType.INVALIDATE;
    if (
      prev &&
      mergeable &&
      prev.type === event.type &&
      prev.markId === event.markId &&
      prev.path === event.path &&
      prev.from === event.from &&
      prev.to === event.to
    ) {
      prev.count = (prev.count ?? 1) + (event.count ?? 1);
      continue;
    }
    merged.push({ ...event });
  }
  return merged;
}

export class FanotifyRecoveryValidator {
  constructor() {
    this.marks = new Map(); // id -> { id, path, valid, invalidReason }
    this.epoch = 0;
    // Per mark, per epoch: received non-overflow seqs + overflow positions.
    this._seqs = new Map(); // `${markId}@${epoch}` -> { seqs: number[], overflows: number[] }
    this._renames = []; // received rename events (post-merge)
    this._deletedDirs = [];
    this._restarts = 0;
  }

  addMark({ id, path }) {
    if (!id || !path) throw new Error('mark requires id and path');
    this.marks.set(id, { id, path, valid: true, invalidReason: null, epoch: this.epoch });
    return this.marks.get(id);
  }

  _track(markId) {
    const key = `${markId}@${this.epoch}`;
    if (!this._seqs.has(key)) this._seqs.set(key, { seqs: [], overflows: [] });
    return this._seqs.get(key);
  }

  ingest(events) {
    const queue = mergeQueue(events);
    for (const event of queue) this._ingestOne(event);
    return queue;
  }

  _ingestOne(event) {
    const targets =
      event.markId != null
        ? [event.markId]
        : [...this.marks.keys()]; // global overflow applies to every mark

    if (event.type === EventType.OVERFLOW) {
      for (const id of targets) this._track(id).overflows.push(event.seq);
      return;
    }

    if (event.type === EventType.INVALIDATE) {
      for (const id of targets) this._invalidate(id, event.reason ?? 'mark_invalidated');
      return;
    }

    const mark = this.marks.get(event.markId);
    if (!mark || !mark.valid || mark.epoch !== this.epoch) return; // event for a dead mark

    this._track(event.markId).seqs.push(event.seq);

    if (event.type === EventType.RENAME) {
      this._renames.push({ ...event, epoch: this.epoch });
    } else if (event.type === EventType.DELETE_DIR) {
      this._deletedDirs.push({ ...event, epoch: this.epoch });
      for (const m of this.marks.values()) {
        if (m.valid && isPrefixDir(event.path, m.path)) {
          this._invalidate(m.id, `directory_deleted:${event.path}`);
        }
      }
    }
  }

  _invalidate(markId, reason) {
    const mark = this.marks.get(markId);
    if (mark && mark.valid) {
      mark.valid = false;
      mark.invalidReason = reason;
    }
  }

  /** Simulate a daemon restart: all fanotify marks are lost. */
  restart() {
    this.epoch += 1;
    this._restarts += 1;
    for (const mark of this.marks.values()) {
      if (mark.valid) {
        mark.valid = false;
        mark.invalidReason = 'daemon_restart';
      }
    }
  }

  _missingRanges() {
    const ranges = [];
    for (const [key, { seqs, overflows }] of this._seqs) {
      if (overflows.length === 0) continue;
      const [markId, epoch] = key.split('@');
      const sorted = [...seqs].sort((a, b) => a - b);
      for (const overflowSeq of overflows.sort((a, b) => a - b)) {
        const before = sorted.filter((s) => s < overflowSeq).pop() ?? null;
        const after = sorted.find((s) => s > overflowSeq) ?? null;
        ranges.push({
          markId,
          epoch: Number(epoch),
          from: before == null ? null : before + 1,
          to: after == null ? null : after - 1,
          openEnded: after == null,
        });
      }
    }
    return ranges;
  }

  /**
   * @param {object} [opts]
   * @param {Array} [opts.droppedEvents] ground-truth events the kernel dropped
   *   (known in simulation) for precise missed-file reporting.
   */
  analyze({ droppedEvents = [] } = {}) {
    const missingRanges = this._missingRanges();
    const missedFiles = [];
    const rescanDirs = new Map(); // path -> { path, reason, markId }
    const recoveryActions = [];

    const addRescan = (path, reason, markId) => {
      const existing = rescanDirs.get(path);
      if (!existing) rescanDirs.set(path, { path, reason, markId });
    };

    // 1. Missing ranges -> rescan the owning mark root; open tails need full rescans.
    for (const range of missingRanges) {
      const mark = this.marks.get(range.markId);
      if (!mark) continue;
      addRescan(mark.path, 'overflow_gap', range.markId);
      recoveryActions.push({
        action: range.openEnded ? 'full_rescan' : 'rescan',
        path: mark.path,
        markId: range.markId,
        reason: 'overflow_gap',
        range: { from: range.from, to: range.to },
      });
    }

    // 2. Precise missed files from ground-truth dropped events.
    for (const dropped of droppedEvents) {
      const path = dropped.path ?? dropped.from;
      if (path) {
        missedFiles.push({ path, markId: dropped.markId ?? null, reason: 'dropped_by_overflow' });
      }
      if (dropped.type === EventType.RENAME && dropped.to) {
        missedFiles.push({ path: dropped.to, markId: dropped.markId ?? null, reason: 'dropped_by_overflow' });
      }
    }

    // 3. Heuristic: a rename whose source was never seen after a gap means the
    //    MOVED_FROM half was lost -> the source file was missed.
    for (const rename of this._renames) {
      const gapBefore = missingRanges.some(
        (r) => r.markId === rename.markId && (r.to == null || r.to >= rename.seq - 1),
      );
      if (gapBefore && rename.from) {
        missedFiles.push({ path: rename.from, markId: rename.markId, reason: 'rename_source_lost' });
      }
      if (rename.isDir) {
        addRescan(dirname(rename.from), 'directory_migration', rename.markId);
        addRescan(dirname(rename.to), 'directory_migration', rename.markId);
      }
    }

    // 4. Deleted directories: rescan the parent, marks below are already invalid.
    for (const del of this._deletedDirs) {
      addRescan(dirname(del.path), 'directory_deleted', del.markId);
    }

    // 5. Invalid marks and their recovery actions.
    const invalidMarks = [...this.marks.values()]
      .filter((m) => !m.valid)
      .map((m) => ({ id: m.id, path: m.path, reason: m.invalidReason }));

    for (const m of invalidMarks) {
      if (m.reason === 'daemon_restart') {
        recoveryActions.push({ action: 'reestablish_mark', markId: m.id, path: m.path, reason: m.reason });
        recoveryActions.push({ action: 'full_rescan', path: m.path, markId: m.id, reason: m.reason });
      } else if (m.reason?.startsWith('directory_deleted')) {
        recoveryActions.push({ action: 'remove_mark', markId: m.id, path: m.path, reason: m.reason });
      } else {
        recoveryActions.push({ action: 'reestablish_mark', markId: m.id, path: m.path, reason: m.reason });
      }
    }

    // 6. Collapse rescan dirs covered by an ancestor (like event merging).
    const collapsed = [...rescanDirs.values()].filter(
      (dir) =>
        ![...rescanDirs.values()].some(
          (other) => other !== dir && isPrefixDir(other.path, dir.path),
        ),
    );

    return {
      epoch: this.epoch,
      restarts: this._restarts,
      missingRanges,
      missedFiles,
      invalidMarks,
      rescanDirs: collapsed,
      recoveryActions,
    };
  }
}
