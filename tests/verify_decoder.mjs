import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  detectArtifactType,
  decodeHqSnap,
  decodeHqLog,
  diffHqSnaps,
} from '../docs/decoder.js';

const [snapPath, logPath] = process.argv.slice(2);
assert.ok(snapPath && logPath, 'Usage: node verify_decoder.mjs <file.hqsnap> <file.hqlog>');

// 1. Verify real Rust-encoded .hqsnap
const snapBytes = new Uint8Array(fs.readFileSync(snapPath));
assert.equal(detectArtifactType(snapBytes), 'hqsnap');
const snap = decodeHqSnap(snapBytes);
assert.ok(snap.entries.length > 10, `expected >10 entries, got ${snap.entries.length}`);
for (const entry of snap.entries) {
  if (entry.skippedLarge) assert.equal(entry.fp, null);
  else assert.ok(entry.fp.hex.startsWith('48515331'));
}
console.log(`HQSNAP0${snap.version} OK: label=${snap.rootLabel}, entries=${snap.entries.length}, totalBytes=${snap.totalBytes}, crc32=0x${snap.crc32.toString(16)}`);

// Self-diff must report 0 changes
const selfDiff = diffHqSnaps(snap, snap);
const skipped = snap.entries.filter(entry => entry.skippedLarge).length;
assert.equal(selfDiff.unchanged, snap.entries.length - skipped);
assert.equal(selfDiff.byteVerifiedUnchangedCount, snap.version === 2 ? selfDiff.unchanged : 0);
assert.equal(selfDiff.unanalyzed, skipped);
assert.equal(selfDiff.changes.length, skipped);
assert.ok(selfDiff.changes.every(change => change.kind === 'unanalyzed'));

// Tamper 1 bit -> CRC32 must throw
const tamperedSnap = new Uint8Array(snapBytes);
tamperedSnap[20] ^= 1;
assert.throws(() => decodeHqSnap(tamperedSnap), /CRC32 mismatch/);

// 2. Verify real Rust-encoded .hqlog
const logBytes = new Uint8Array(fs.readFileSync(logPath));
assert.equal(detectArtifactType(logBytes), 'hqlog');
const log = decodeHqLog(logBytes);
assert.equal(log.records.length, 3);
assert.equal(log.records[0].alertLabels, 'OK');
assert.match(log.records[1].alertLabels, /ENCRYPTION_BURST/);
assert.match(log.records[2].alertLabels, /EMBEDDED_ANOMALY/);
console.log(`HQSLOG01 OK: records=${log.records.length}, alerts=[${log.records.map(r => r.alertLabels).join(' | ')}]`);

// Tamper 1 bit in record #1 -> CRC32 must throw
const tamperedLog = new Uint8Array(logBytes);
tamperedLog[16 + 10] ^= 1;
assert.throws(() => decodeHqLog(tamperedLog), /CRC32 mismatch/);

console.log('ALL_RUST_TO_JS_BINARY_COMPAT_CHECKS_PASSED');
