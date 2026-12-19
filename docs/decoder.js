/**
 * HQ-Sphere Binary Artifact Decoders (HQSNAP01, HQSNAP02 & HQSLOG01)
 * 100% pure JS DataView — zero dependencies, byte-compatible with crates/hq-artifact.
 */

export const MEDIA_FORMATS = [
  'unknown',
  'png',
  'webp_lossless',
  'webp_lossy',
  'bmp',
  'wav_pcm',
  'jpeg',
];

export const FLAG_LSB_APPLICABLE = 1 << 0;
export const FLAG_FLAT_SYNTHETIC = 1 << 1;
export const FLAG_LSB_SUSPICIOUS = 1 << 2;
export const FLAG_SKIPPED_LARGE = 1 << 3;

export const ALERT_EMBEDDED_ANOMALY = 1 << 0;
export const ALERT_ENCRYPTION_BURST = 1 << 1;
export const ALERT_STRUCTURAL_SHIFT = 1 << 2;

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32Ieee(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

const td = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});

function uint64(dv, pos) {
  const n = Number(dv.getBigUint64(pos, true));
  if (!Number.isSafeInteger(n)) throw new Error('64-bit field exceeds safe integer precision');
  return n;
}

function noiseAt(dv, pos) {
  const noise = dv.getFloat32(pos, true);
  if (!(noise >= 0 && noise <= 1)) throw new Error('Invalid noise ratio');
  return noise;
}

function fingerprint(bytes) {
  const fp = decodeHqs1(bytes);
  if (!fp) throw new Error('Invalid HQS1 fingerprint');
  return fp;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function decodeHqs1(fpBytes) {
  if (fpBytes.length !== 56) return null;
  const magic = String.fromCharCode(...fpBytes.subarray(0, 4));
  if (magic !== 'HQS1') return null;
  const dv = new DataView(fpBytes.buffer, fpBytes.byteOffset, 56);
  const h = new Float32Array(9);
  for (let i = 0; i < 9; i++) h[i] = dv.getFloat32(4 + i * 4, true);
  const q = new Float32Array(4);
  for (let i = 0; i < 4; i++) q[i] = dv.getFloat32(40 + i * 4, true);
  if (!h.every(Number.isFinite) || !q.every(Number.isFinite)) return null;
  const e0 = h[0] * h[0];
  const e1 = h[1] * h[1] + h[2] * h[2] + h[3] * h[3];
  const e2 = h[4] * h[4] + h[5] * h[5] + h[6] * h[6] + h[7] * h[7] + h[8] * h[8];
  const energy = [e0, e1, e2].map(Math.fround);
  if (!energy.every(Number.isFinite)) return null;
  return {
    harmonics: h, quaternion: q, hex: bytesToHex(fpBytes),
    e0: energy[0], e1: energy[1], e2: energy[2],
  };
}

export function compareHqs1(a, b) {
  let sq = 0;
  for (let i = 0; i < 9; i++) {
    const d = a.harmonics[i] - b.harmonics[i];
    sq += d * d;
  }
  const dFull = Math.sqrt(sq);
  const dInv = Math.sqrt(
    (a.e0 - b.e0) ** 2 + (a.e1 - b.e1) ** 2 + (a.e2 - b.e2) ** 2
  );
  let dot = 0, aa = 0, bb = 0;
  for (let i = 0; i < 4; i++) {
    const x = a.quaternion[i], y = b.quaternion[i];
    dot += x * y;
    aa += x * x;
    bb += y * y;
  }
  const norm = Math.sqrt(aa) * Math.sqrt(bb);
  const cos = norm === 0 ? 1 : Math.min(1, Math.abs(dot) / norm);
  return {
    dFull: Math.fround(dFull),
    dInv: Math.fround(dInv),
    deltaThetaDeg: Math.fround(2 * Math.acos(cos) * 180 / Math.PI),
  };
}

export function detectArtifactType(u8) {
  if (u8.length < 8) return 'unknown';
  const magic = String.fromCharCode(...u8.subarray(0, 8));
  if (magic === 'HQSNAP01' || magic === 'HQSNAP02') return 'hqsnap';
  if (magic === 'HQSLOG01') return 'hqlog';
  return 'unknown';
}

// Keep the profile in sync with hq-artifact snapshot/audit.rs and snapshot/diff.rs.
const sourceExt = /[^/]\.(rs|py|js|ts|tsx|jsx|go|c|h|cpp|hpp|java|rb|php|sh|sql|md|txt|toml|yaml|yml|json|xml|html|css)$/i;

function alertKinds(e) {
  if (e.skippedLarge) return [];
  const kinds = [];
  if (e.lsbSuspicious) kinds.push('HQ001');
  if (e.trailingBytes >= 16) kinds.push('HQ002');
  if (!e.mediaFormat && e.anomalyCount > 0) kinds.push('HQ003');
  if (!e.mediaFormat && e.sizeBytes >= 4096 && e.noiseRatio >= Math.fround(0.9)
      && sourceExt.test(e.relPath)) kinds.push('HQ004');
  return kinds;
}

const high = kind => kind !== 'HQ004';

export function hasEntryAlert(e) {
  return alertKinds(e).some(high);
}

export function decodeHqSnap(u8) {
  if (u8.length < 40) throw new Error('Snapshot truncated (< 40 bytes)');
  const payload = u8.subarray(0, u8.length - 4);
  const dvAll = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const expectedCrc = dvAll.getUint32(u8.length - 4, true);
  const actualCrc = crc32Ieee(payload);
  if (actualCrc !== expectedCrc) {
    throw new Error(
      `CRC32 mismatch: expected 0x${expectedCrc.toString(16).padStart(8, '0')}, got 0x${actualCrc.toString(16).padStart(8, '0')}`
    );
  }

  let pos = 0;
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const magic = td.decode(payload.subarray(0, 8));
  if (magic !== 'HQSNAP01' && magic !== 'HQSNAP02') throw new Error(`Invalid magic: ${magic}`);
  pos += 8;

  const version = dv.getUint32(pos, true); pos += 4;
  if (version !== (magic === 'HQSNAP02' ? 2 : 1)) throw new Error(`Unsupported HQSNAP version: ${version}`);
  const createdUnix = uint64(dv, pos); pos += 8;
  const totalBytes = uint64(dv, pos); pos += 8;
  const labelLen = dv.getUint32(pos, true); pos += 4;
  if (pos + labelLen + 4 > payload.length) throw new Error('Truncated snapshot label');
  const rootLabel = td.decode(payload.subarray(pos, pos + labelLen)); pos += labelLen;
  const count = dv.getUint32(pos, true); pos += 4;

  const entryBytes = version === 2 ? 154 : 122;
  if (count * entryBytes > payload.length - pos) throw new Error('Invalid snapshot entry count');
  const entries = [];
  const paths = new Set();
  for (let i = 0; i < count; i++) {
    const pLen = dv.getUint32(pos, true); pos += 4;
    if (pos + pLen + entryBytes - 4 > payload.length) throw new Error(`Truncated snapshot entry #${i}`);
    const relPath = td.decode(payload.subarray(pos, pos + pLen)); pos += pLen;
    if (version === 2) {
      if (paths.has(relPath)) throw new Error('Duplicate snapshot path');
      paths.add(relPath);
    }
    const sizeBytes = uint64(dv, pos); pos += 8;
    const mtimeUnix = uint64(dv, pos); pos += 8;
    const fpBytes = payload.slice(pos, pos + 56); pos += 56;
    const noiseRatio = noiseAt(dv, pos); pos += 4;
    const anomalyCount = dv.getUint32(pos, true); pos += 4;
    const firstAnomalyOffset = uint64(dv, pos); pos += 8;
    const firstAnomalyLen = uint64(dv, pos); pos += 8;
    const mediaFormat = payload[pos++];
    const mediaFlags = payload[pos++];
    const mediaWidth = dv.getUint32(pos, true); pos += 4;
    const mediaHeight = dv.getUint32(pos, true); pos += 4;
    const trailingBytes = uint64(dv, pos); pos += 8;
    const rsPayloadEst = dv.getFloat32(pos, true); pos += 4;

    if (!Number.isFinite(rsPayloadEst)) throw new Error('Invalid payload estimate');
    const skippedLarge = (mediaFlags & FLAG_SKIPPED_LARGE) !== 0;
    let contentSha256 = null;
    if (version === 2) {
      const hash = payload.subarray(pos, pos + 32);
      pos += 32;
      if (skippedLarge && hash.some(Boolean)) throw new Error('Digest on skipped file');
      if (!skippedLarge) contentSha256 = bytesToHex(hash);
    }
    const entry = {
      contentSha256,
      relPath,
      sizeBytes,
      mtimeUnix,
      fingerprint: fpBytes,
      fp: skippedLarge ? null : fingerprint(fpBytes),
      noiseRatio,
      anomalyCount,
      firstAnomalyOffset,
      firstAnomalyLen,
      mediaFormat,
      mediaFormatName: MEDIA_FORMATS[mediaFormat] || 'unknown',
      mediaWidth,
      mediaHeight,
      trailingBytes,
      rsPayloadEst,
      mediaFlags,
      lsbApplicable: (mediaFlags & FLAG_LSB_APPLICABLE) !== 0,
      isFlatSynthetic: (mediaFlags & FLAG_FLAT_SYNTHETIC) !== 0,
      lsbSuspicious: (mediaFlags & FLAG_LSB_SUSPICIOUS) !== 0,
      skippedLarge,
    };
    entry.alertKinds = alertKinds(entry);
    entry.hasAlert = entry.alertKinds.some(high);
    entries.push(entry);
  }
  if (pos !== payload.length) throw new Error('Unexpected bytes after snapshot entries');

  return {
    type: 'hqsnap',
    version,
    createdUnix,
    totalBytes,
    rootLabel,
    crc32: actualCrc,
    entries,
  };
}

export function diffHqSnaps(oldSnap, newSnap) {
  const oldMap = new Map(oldSnap.entries.map((e) => [e.relPath, e]));
  const newMap = new Map(newSnap.entries.map((e) => [e.relPath, e]));
  const integrityMode = oldSnap.version !== newSnap.version ? 'mixed_hqs1'
    : oldSnap.version === 2 ? 'sha256' : 'structural_hqs1';
  let structuralMatchCount = 0, byteVerifiedUnchangedCount = 0;
  let unanalyzed = 0, added = 0, removed = 0, changed = 0, newAlerts = 0;
  const changes = [];

  for (const [path, o] of oldMap) {
    if (!newMap.has(path)) {
      removed++;
      changes.push({ relPath: path, kind: 'removed', oldSize: o.sizeBytes, newSize: null, metrics: null, detail: `Removed (${o.sizeBytes} B)` });
    }
  }

  for (const [path, n] of newMap) {
    const o = oldMap.get(path);
    const prev = o ? alertKinds(o) : [];
    const next = alertKinds(n);
    const isNewAlert = next.some(k => high(k) && !prev.includes(k))
      || (next.includes('HQ003') && n.anomalyCount > (o?.anomalyCount ?? 0));
    if (isNewAlert) newAlerts++;
    const gap = Boolean(o?.skippedLarge || n.skippedLarge);
    if (gap) unanalyzed++;
    if (!o) added++;
    if (!o || gap) {
      changes.push({
        relPath: path,
        kind: isNewAlert ? 'new_alert' : !o ? 'added' : 'unanalyzed',
        oldSize: o?.sizeBytes ?? null,
        newSize: n.sizeBytes,
        metrics: null,
        unanalyzed: gap,
        alerts: next,
        detail: [!o ? 'Added' : '', gap ? 'Incomplete coverage' : '', ...next].filter(Boolean).join(' · '),
      });
      continue;
    }

    const fpEq = o.fp && n.fp && o.fp.hex === n.fp.hex;
    const metaEq = o.sizeBytes === n.sizeBytes && o.mediaFormat === n.mediaFormat
      && o.mediaFlags === n.mediaFlags && o.anomalyCount === n.anomalyCount
      && o.trailingBytes === n.trailingBytes && prev.join() === next.join();
    if (fpEq && metaEq) {
      structuralMatchCount++;
      if (integrityMode !== 'sha256') continue;
      if (o.contentSha256 && o.contentSha256 === n.contentSha256) {
        byteVerifiedUnchangedCount++;
        continue;
      }
    }

    changed++;
    const m = compareHqs1(o.fp, n.fp);
    let kind = 'modified';
    let detail = `Modified (${o.sizeBytes} → ${n.sizeBytes} B · d_full=${m.dFull.toFixed(4)} · Δθ=${m.deltaThetaDeg.toFixed(1)}°)`;
    if (isNewAlert) {
      kind = 'new_alert';
      detail = `NEW ALERT: trailing=${n.trailingBytes}B, lsb=${n.lsbSuspicious}, anom=${n.anomalyCount}`;
    } else if (fpEq && metaEq) {
      detail = 'Structural match without matching SHA-256 digests';
    } else if (m.dInv < 1e-3 && m.dFull >= 0.05) {
      kind = 'xor_obfuscated';
      detail = `Possible bitwise inversion (d_inv=${m.dInv.toFixed(6)}, d_full=${m.dFull.toFixed(4)})`;
    } else if (m.dInv < 1e-3 && m.dFull < 1e-3 && m.deltaThetaDeg >= 1.0) {
      kind = 'block_reordered';
      detail = `Possible block reorder (d_full=${m.dFull.toFixed(6)}, Δθ=${m.deltaThetaDeg.toFixed(2)}°)`;
    }

    changes.push({ relPath: path, kind, oldSize: o.sizeBytes, newSize: n.sizeBytes,
      digestMismatch: integrityMode === 'sha256' && o.contentSha256 !== n.contentSha256, metrics: m, detail, previousAlerts: prev, alerts: next });
  }

  changes.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return {
    integrityMode, structuralMatchCount, byteVerifiedUnchangedCount,
    unchanged: integrityMode === 'structural_hqs1' ? structuralMatchCount : byteVerifiedUnchangedCount,
    unanalyzed, added, removed, changed, newAlerts, changes,
  };
}

export function decodeHqLog(u8) {
  if (u8.length < 16) throw new Error('HQSLOG01 truncated (< 16-byte header)');
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const magic = String.fromCharCode(...u8.subarray(0, 8));
  if (magic !== 'HQSLOG01') throw new Error(`Invalid magic: ${magic}`);
  const version = dv.getUint32(8, true);
  const recordSize = dv.getUint32(12, true);
  if (version !== 1 || recordSize !== 96) {
    throw new Error(`Unsupported HQSLOG version=${version} recordSize=${recordSize}`);
  }

  const bodyLen = u8.length - 16;
  const count = Math.floor(bodyLen / 96);
  const partialTailBytes = bodyLen % 96;
  const records = [];

  for (let i = 0; i < count; i++) {
    const base = 16 + i * 96;
    const frame = u8.subarray(base, base + 96);
    const expectedCrc = dv.getUint32(base + 92, true);
    const actualCrc = crc32Ieee(frame.subarray(0, 92));
    if (actualCrc !== expectedCrc) {
      throw new Error(`Record #${i} CRC32 mismatch`);
    }
    const fpBytes = frame.slice(24, 80);
    const alertFlags = dv.getUint32(base + 88, true);
    const labels = [];
    if (alertFlags & ALERT_EMBEDDED_ANOMALY) labels.push('EMBEDDED_ANOMALY');
    if (alertFlags & ALERT_ENCRYPTION_BURST) labels.push('ENCRYPTION_BURST');
    if (alertFlags & ALERT_STRUCTURAL_SHIFT) labels.push('STRUCTURAL_SHIFT');

    if (alertFlags & ~(ALERT_EMBEDDED_ANOMALY | ALERT_ENCRYPTION_BURST | ALERT_STRUCTURAL_SHIFT)) {
      labels.push('UNKNOWN_FLAG');
    }
    records.push({
      index: i,
      timestampMs: uint64(dv, base),
      streamOffset: uint64(dv, base + 8),
      chunkLen: dv.getUint32(base + 16, true),
      sourceHash: dv.getUint32(base + 20, true),
      fp: fingerprint(fpBytes),
      noiseRatio: noiseAt(dv, base + 80),
      anomalyCount: dv.getUint32(base + 84, true),
      alertFlags,
      alertLabels: labels.length ? labels.join(', ') : 'OK',
      hasHighAlert: (alertFlags & (ALERT_EMBEDDED_ANOMALY | ALERT_ENCRYPTION_BURST)) !== 0,
    });
  }

  return {
    type: 'hqlog',
    version,
    recordSize,
    partialTailBytes,
    records,
  };
}
