import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FanotifyRecoveryValidator,
  mergeQueue,
  EventType,
} from '../src/fanotify-recovery.js';

const perm = (seq, markId, path) => ({ seq, markId, type: EventType.PERM, path });

test('queue overflow: missing range computed from seq gap', () => {
  const v = new FanotifyRecoveryValidator();
  v.addMark({ id: 'm1', path: '/data' });
  v.ingest([
    perm(1, 'm1', '/data/a.txt'),
    perm(2, 'm1', '/data/b.txt'),
    { seq: 3, markId: 'm1', type: EventType.OVERFLOW },
    perm(7, 'm1', '/data/c.txt'),
  ]);
  const report = v.analyze({
    droppedEvents: [
      { seq: 4, markId: 'm1', type: EventType.PERM, path: '/data/secret.txt' },
      { seq: 5, markId: 'm1', type: EventType.PERM, path: '/data/moved.swp' },
    ],
  });
  assert.deepEqual(report.missingRanges, [
    { markId: 'm1', epoch: 0, from: 3, to: 6, openEnded: false },
  ]);
  assert.deepEqual(
    report.missedFiles.map((f) => f.path).sort(),
    ['/data/moved.swp', '/data/secret.txt'],
  );
  assert.deepEqual(report.rescanDirs, [
    { path: '/data', reason: 'overflow_gap', markId: 'm1' },
  ]);
  assert.ok(
    report.recoveryActions.some(
      (a) => a.action === 'rescan' && a.path === '/data' && a.reason === 'overflow_gap',
    ),
  );
});

test('queue overflow: open-ended tail triggers full rescan', () => {
  const v = new FanotifyRecoveryValidator();
  v.addMark({ id: 'm1', path: '/data' });
  v.ingest([
    perm(1, 'm1', '/data/a.txt'),
    { seq: 2, markId: 'm1', type: EventType.OVERFLOW },
  ]);
  const report = v.analyze();
  assert.deepEqual(report.missingRanges, [
    { markId: 'm1', epoch: 0, from: 2, to: null, openEnded: true },
  ]);
  assert.ok(report.recoveryActions.some((a) => a.action === 'full_rescan'));
});

test('event merging: consecutive duplicate perm events coalesce', () => {
  const merged = mergeQueue([
    perm(1, 'm1', '/data/a.txt'),
    perm(2, 'm1', '/data/a.txt'),
    perm(3, 'm1', '/data/a.txt'),
    perm(4, 'm1', '/data/b.txt'),
    { seq: 5, markId: 'm1', type: EventType.OVERFLOW },
    { seq: 6, markId: 'm1', type: EventType.OVERFLOW },
  ]);
  assert.equal(merged.length, 4);
  assert.equal(merged[0].count, 3);
  assert.equal(merged[1].count, undefined);
  // overflow markers are structural boundaries and never merge
  assert.equal(merged[2].type, EventType.OVERFLOW);
  assert.equal(merged[3].type, EventType.OVERFLOW);
});

test('directory migration: rename of a dir rescans both parents, lost source reported', () => {
  const v = new FanotifyRecoveryValidator();
  v.addMark({ id: 'm1', path: '/srv' });
  v.ingest([
    perm(1, 'm1', '/srv/old/app/config.yml'),
    { seq: 2, markId: 'm1', type: EventType.OVERFLOW },
    // MOVED_FROM (seq 3) was dropped; only MOVED_TO side arrived.
    {
      seq: 4,
      markId: 'm1',
      type: EventType.RENAME,
      from: '/srv/old/app',
      to: '/srv/new/app',
      isDir: true,
    },
  ]);
  const report = v.analyze();
  assert.ok(
    report.missedFiles.some(
      (f) => f.path === '/srv/old/app' && f.reason === 'rename_source_lost',
    ),
  );
  const rescanPaths = report.rescanDirs.map((d) => d.path).sort();
  assert.deepEqual(rescanPaths, ['/srv']); // /srv/old and /srv/new collapse into /srv
  assert.ok(
    report.recoveryActions.some(
      (a) => a.action === 'rescan' && a.path === '/srv' && a.reason === 'overflow_gap',
    ),
  );
});

test('directory deletion invalidates marks below it', () => {
  const v = new FanotifyRecoveryValidator();
  v.addMark({ id: 'm1', path: '/srv' });
  v.addMark({ id: 'm2', path: '/srv/cache' });
  v.ingest([{ seq: 1, markId: 'm1', type: EventType.DELETE_DIR, path: '/srv/cache' }]);
  const report = v.analyze();
  assert.deepEqual(report.invalidMarks, [
    { id: 'm2', path: '/srv/cache', reason: 'directory_deleted:/srv/cache' },
  ]);
  assert.ok(
    report.recoveryActions.some((a) => a.action === 'remove_mark' && a.markId === 'm2'),
  );
  assert.ok(report.rescanDirs.some((d) => d.path === '/srv' && d.reason === 'directory_deleted'));
});

test('explicit mark invalidation is reported as an erroneous mark', () => {
  const v = new FanotifyRecoveryValidator();
  v.addMark({ id: 'm1', path: '/mnt/usb' });
  v.ingest([{ seq: 1, markId: 'm1', type: EventType.INVALIDATE, reason: 'unmount' }]);
  const report = v.analyze();
  assert.deepEqual(report.invalidMarks, [
    { id: 'm1', path: '/mnt/usb', reason: 'unmount' },
  ]);
  assert.ok(
    report.recoveryActions.some(
      (a) => a.action === 'reestablish_mark' && a.markId === 'm1',
    ),
  );
});

test('daemon restart: marks lost, full rescan + re-establish, seq tracking resets', () => {
  const v = new FanotifyRecoveryValidator();
  v.addMark({ id: 'm1', path: '/data' });
  v.ingest([perm(1, 'm1', '/data/a.txt')]);
  v.restart();

  let report = v.analyze();
  assert.equal(report.restarts, 1);
  assert.deepEqual(report.invalidMarks, [
    { id: 'm1', path: '/data', reason: 'daemon_restart' },
  ]);
  assert.ok(
    report.recoveryActions.some(
      (a) => a.action === 'reestablish_mark' && a.markId === 'm1',
    ),
  );
  assert.ok(
    report.recoveryActions.some(
      (a) => a.action === 'full_rescan' && a.reason === 'daemon_restart',
    ),
  );

  // Re-establish the mark in the new epoch; old-epoch gaps do not leak through.
  v.addMark({ id: 'm1', path: '/data' });
  v.ingest([perm(2, 'm1', '/data/fresh.txt')]);
  report = v.analyze();
  assert.equal(report.invalidMarks.length, 0);
  assert.equal(report.missingRanges.length, 0);
});

test('global overflow (no markId) applies to every mark', () => {
  const v = new FanotifyRecoveryValidator();
  v.addMark({ id: 'm1', path: '/a' });
  v.addMark({ id: 'm2', path: '/b' });
  v.ingest([
    perm(1, 'm1', '/a/x'),
    perm(1, 'm2', '/b/y'),
    { seq: 2, type: EventType.OVERFLOW },
  ]);
  const report = v.analyze();
  assert.deepEqual(
    report.missingRanges.map((r) => r.markId).sort(),
    ['m1', 'm2'],
  );
});
