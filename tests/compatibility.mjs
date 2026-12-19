import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  compareHqs1, crc32Ieee, decodeHqLog, decodeHqSnap, diffHqSnaps, FLAG_SKIPPED_LARGE,
} from '../docs/decoder.js';

const bytes = (path) => new Uint8Array(readFileSync(path));
const demo = (name) => bytes(new URL('../docs/demo/' + name, import.meta.url));
const before = demo('release_v1.hqsnap');
const snap = decodeHqSnap(before);
const log = demo('traffic.hqlog');
const view = (buf) => new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
const countAt = 32 + view(before).getUint32(28, true);
const pathAt = countAt + 8;
const fields = pathAt + view(before).getUint32(pathAt - 4, true);

// Keep the checksum valid so each test exercises the intended field.
function edit(fn, buf = before.slice()) {
  fn(buf, view(buf));
  view(buf).setUint32(buf.length - 4, crc32Ieee(buf.subarray(0, -4)), true);
  return buf;
}

// Promote one v1 fixture entry to v2 and keep a valid CRC on every mutation.
const digestAt = fields + 118;
const v2 = edit((b, dv) => {
  b.set(before.subarray(0, digestAt));
  b[7] = '2'.charCodeAt(0);
  dv.setUint32(8, 2, true);
  dv.setUint32(countAt, 1, true);
  b.fill(0x42, digestAt, digestAt + 32);
}, new Uint8Array(digestAt + 36));
const full = decodeHqSnap(v2);
assert.equal(full.entries[0].contentSha256, '42'.repeat(32));
assert.equal(diffHqSnaps(full, full).byteVerifiedUnchangedCount, 1);
const changedDigest = decodeHqSnap(edit(b => { b[digestAt] ^= 1; }, v2.slice()));
const collision = diffHqSnaps(full, changedDigest);
assert.equal(collision.integrityMode, 'sha256');
assert.equal(collision.structuralMatchCount, 1);
assert.equal(collision.unchanged, 0);
assert.equal(collision.changed, 1);
assert.equal(collision.changes[0].digestMismatch, true);
for (const mixed of [diffHqSnaps(full, snap), diffHqSnaps(snap, full)]) {
  assert.equal(mixed.integrityMode, 'mixed_hqs1');
  assert.equal(mixed.unchanged, 0);
  assert.equal(mixed.structuralMatchCount, 1);
}
assert.throws(() => decodeHqSnap(edit(b => { b[fields + 97] |= FLAG_SKIPPED_LARGE; }, v2.slice())), /skipped/);
assert.throws(() => decodeHqSnap(edit(() => {}, v2.slice(0, -1))), /Truncated|count/);

const skipped = decodeHqSnap(edit(b => { b[fields + 97] |= FLAG_SKIPPED_LARGE; }));
const same = diffHqSnaps(skipped, skipped);
assert.equal(same.unchanged, snap.entries.length - 1);
assert.equal(same.structuralMatchCount, same.unchanged);
assert.equal(same.byteVerifiedUnchangedCount, 0);
assert.equal(same.unanalyzed, 1);
assert.equal(same.changes[0].kind, 'unanalyzed');
assert.equal(same.changes[0].metrics, null);
assert.equal(skipped.entries[0].hasAlert, false);
assert.equal(skipped.entries[0].fp, null);
const single = (props) => ({entries: [{
  ...snap.entries[0], relPath: 's.RS', sizeBytes: 4096, mediaFormat: 0, mediaFlags: 0,
  trailingBytes: 0, anomalyCount: 0, lsbSuspicious: false, noiseRatio: 0, ...props,
}]});
const diff = (a, b) => diffHqSnaps(single(a), single(b));
assert.equal(diff({trailingBytes: 16}, {trailingBytes: 16, anomalyCount: 1}).newAlerts, 1);
assert.equal(diff({anomalyCount: 1}, {anomalyCount: 2}).newAlerts, 1);
assert.equal(diff({anomalyCount: 1}, {anomalyCount: 1}).newAlerts, 0);
assert.equal(diff({}, {mediaFormat: 6, anomalyCount: 2}).newAlerts, 0);
assert.equal(diff({}, {mediaFlags: 2}).changed, 1);
assert.equal(diff({}, {noiseRatio: Math.fround(0.9)}).changed, 1);
assert.equal(diff({}, {noiseRatio: Math.fround(0.9)}).newAlerts, 0);
assert.equal(diff({skippedLarge: true}, {anomalyCount: 1}).newAlerts, 1);
assert.equal(diff({skippedLarge: true}, {anomalyCount: 1}).changed, 0);
assert.equal(diff({}, {skippedLarge: true, anomalyCount: 1}).newAlerts, 0);

for (const invalid of [
  edit((b,v) => v.setUint32(countAt, 0xffffffff, true)),
  edit((b,v) => v.setUint32(28, b.length, true)),
  edit((b,v) => v.setUint32(pathAt - 4, b.length, true)),
  edit((b,v) => v.setUint32(countAt, 0, true)),
  edit((b,v) => v.setBigUint64(fields, 2n ** 53n, true)),
  edit(b => { b[pathAt] = 0xff; }),
  edit(b => { b[fields + 16] ^= 1; }),
  edit((b,v) => v.setFloat32(fields + 72, NaN, true)),
  edit((b,v) => v.setFloat32(fields + 20, 1e30, true)),
  edit(() => {}, before.slice(0, 27)),
]) assert.throws(() => decodeHqSnap(invalid));
const short = decodeHqLog(log.subarray(0, -1));
assert.equal(short.partialTailBytes, 95);
assert.equal(short.records.length, 11);
const frame = edit(b => { b[24] ^= 1; }, log.slice(16, 112));
assert.throws(() => decodeHqLog(new Uint8Array([...log.slice(0, 16), ...frame])), /HQS1/);
const fp = snap.entries[0].fp;
const angle = (q, p) => compareHqs1({...fp, quaternion: q}, {...fp, quaternion: p}).deltaThetaDeg;
assert.equal(angle([0,0,0,0], [1,0,0,0]), 0);
assert.equal(angle([0.5,0,0,0], [-0.5,0,0,0]), 0);
assert.equal(angle([0,0,1,0], [1,0,0,0]), 180);

// An optional independent CLI oracle, e.g. hqs diff a.hqsnap b.hqsnap --json.
if (process.argv.length > 2) {
  const [a,b,path] = process.argv.slice(2);
  const js = diffHqSnaps(decodeHqSnap(bytes(a)), decodeHqSnap(bytes(b)));
  const rust = JSON.parse(readFileSync(path, 'utf8'));
  assert.deepEqual([js.integrityMode, js.unchanged, js.structuralMatchCount, js.byteVerifiedUnchangedCount,
    js.unanalyzed, js.added, js.removed, js.changed, js.newAlerts, js.changes.length],
    [rust.integrity_mode, rust.unchanged_count, rust.structural_match_count, rust.byte_verified_unchanged_count,
      rust.unanalyzed_count, rust.added_count, rust.removed_count, rust.changed_count,
      rust.new_security_alerts, rust.changes.length]);
  const byPath = new Map(rust.changes.map(c => [c.rel_path, c]));
  for (const c of js.changes) {
    const expected = byPath.get(c.relPath);
    assert.equal(c.kind, expected.kind === 'new_security_alert' ? 'new_alert' : expected.kind);
    assert.equal(c.metrics === null, expected.d_inv === null);
    if (c.metrics) {
      assert.ok(Math.abs(c.metrics.dFull - expected.d_full) < 1e-6);
      assert.ok(Math.abs(c.metrics.dInv - expected.d_inv) < 1e-6);
      assert.ok(Math.abs(c.metrics.deltaThetaDeg - expected.delta_theta_deg) < 1e-4);
    }
  }
}
console.log('Coverage, flags, bounds, partial records and quaternion checks passed');
