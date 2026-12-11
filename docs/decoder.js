/**
 * HQ-Sphere Binary Artifact Decoders (HQSNAP01 & HQSLOG01)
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

const td = new TextDecoder('utf-8');

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function decodeHqs1(fpBytes) {
  if (fpBytes.length !== 56) return null;
  const magic = td.decode(fpBytes.subarray(0, 4));
  if (magic !== 'HQS1') return null;
  const dv = new DataView(fpBytes.buffer, fpBytes.byteOffset, 56);
  const h = new Float32Array(9);
  for (let i = 0; i < 9; i++) h[i] = dv.getFloat32(4 + i * 4, true);
  const q = new Float32Array(4);
  for (let i = 0; i < 4; i++) q[i] = dv.getFloat32(40 + i * 4, true);
  const e0 = h[0] * h[0];
  const e1 = h[1] * h[1] + h[2] * h[2] + h[3] * h[3];
  const e2 = h[4] * h[4] + h[5] * h[5] + h[6] * h[6] + h[7] * h[7] + h[8] * h[8];
  return { harmonics: h, quaternion: q, e0, e1, e2, hex: bytesToHex(fpBytes) };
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
  let dot = 0;
  for (let i = 0; i < 4; i++) dot += a.quaternion[i] * b.quaternion[i];
  const absDot = Math.min(1.0, Math.abs(dot));
  const deltaThetaDeg = (2.0 * Math.acos(absDot) * 180.0) / Math.PI;
  return { dFull, dInv, deltaThetaDeg };
}

export function detectArtifactType(u8) {
  if (u8.length < 8) return 'unknown';
  const magic = td.decode(u8.subarray(0, 8));
  if (magic === 'HQSNAP01') return 'hqsnap';
  if (magic === 'HQSLOG01') return 'hqlog';
  return 'unknown';
}

export function hasEntryAlert(e) {
  if (e.mediaFormat !== 0) {
    return e.trailingBytes >= 16 || e.lsbSuspicious;
  }
  return e.anomalyCount > 0;
}

export function decodeHqSnap(u8) {
  if (u8.length < 12) throw new Error('Snapshot truncated (< 12 bytes)');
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
  if (magic !== 'HQSNAP01') throw new Error(`Invalid magic: ${magic}`);
  pos += 8;

  const version = dv.getUint32(pos, true); pos += 4;
  if (version !== 1) throw new Error(`Unsupported HQSNAP version: ${version}`);
  const createdUnix = Number(dv.getBigUint64(pos, true)); pos += 8;
  const totalBytes = Number(dv.getBigUint64(pos, true)); pos += 8;
  const labelLen = dv.getUint32(pos, true); pos += 4;
  const rootLabel = td.decode(payload.subarray(pos, pos + labelLen)); pos += labelLen;
  const count = dv.getUint32(pos, true); pos += 4;

  const entries = [];
  for (let i = 0; i < count; i++) {
    const pLen = dv.getUint32(pos, true); pos += 4;
    const relPath = td.decode(payload.subarray(pos, pos + pLen)); pos += pLen;
    const sizeBytes = Number(dv.getBigUint64(pos, true)); pos += 8;
    const mtimeUnix = Number(dv.getBigUint64(pos, true)); pos += 8;
    const fpBytes = payload.slice(pos, pos + 56); pos += 56;
    const noiseRatio = dv.getFloat32(pos, true); pos += 4;
    const anomalyCount = dv.getUint32(pos, true); pos += 4;
    const firstAnomalyOffset = Number(dv.getBigUint64(pos, true)); pos += 8;
    const firstAnomalyLen = Number(dv.getBigUint64(pos, true)); pos += 8;
    const mediaFormat = payload[pos++];
    const mediaFlags = payload[pos++];
    const mediaWidth = dv.getUint32(pos, true); pos += 4;
    const mediaHeight = dv.getUint32(pos, true); pos += 4;
    const trailingBytes = Number(dv.getBigUint64(pos, true)); pos += 8;
    const rsPayloadEst = dv.getFloat32(pos, true); pos += 4;

    const entry = {
      relPath,
      sizeBytes,
      mtimeUnix,
      fingerprint: fpBytes,
      fp: decodeHqs1(fpBytes),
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
      skippedLarge: (mediaFlags & FLAG_SKIPPED_LARGE) !== 0,
    };
    entry.hasAlert = hasEntryAlert(entry);
    entries.push(entry);
  }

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
  let unchanged = 0, added = 0, removed = 0, changed = 0, newAlerts = 0;
  const changes = [];

  for (const [path, o] of oldMap) {
    if (!newMap.has(path)) {
      removed++;
      changes.push({ relPath: path, kind: 'removed', oldSize: o.sizeBytes, newSize: null, metrics: null, detail: `Removed (${o.sizeBytes} B)` });
    }
  }

  for (const [path, n] of newMap) {
    const o = oldMap.get(path);
    if (!o) {
      added++;
      if (n.hasAlert) newAlerts++;
      changes.push({
        relPath: path,
        kind: n.hasAlert ? 'new_alert' : 'added',
        oldSize: null,
        newSize: n.sizeBytes,
        metrics: null,
        detail: n.hasAlert
          ? `Added with ALERT (trailing=${n.trailingBytes}B, lsb=${n.lsbSuspicious}, anom=${n.anomalyCount})`
          : `Added (${n.sizeBytes} B)`,
      });
      continue;
    }

    const fpEq = o.fp && n.fp && o.fp.hex === n.fp.hex;
    const metaEq = o.sizeBytes === n.sizeBytes && o.anomalyCount === n.anomalyCount && o.trailingBytes === n.trailingBytes && o.lsbSuspicious === n.lsbSuspicious;
    if (fpEq && metaEq) {
      unchanged++;
      continue;
    }

    changed++;
    const m = o.fp && n.fp ? compareHqs1(o.fp, n.fp) : { dFull: 0, dInv: 0, deltaThetaDeg: 0 };
    const isNewAlert = !o.hasAlert && n.hasAlert;
    if (isNewAlert) newAlerts++;

    let kind = 'modified';
    let detail = `Modified (${o.sizeBytes} → ${n.sizeBytes} B · d_full=${m.dFull.toFixed(4)} · Δθ=${m.deltaThetaDeg.toFixed(1)}°)`;
    if (isNewAlert) {
      kind = 'new_alert';
      detail = `NEW ALERT: trailing=${n.trailingBytes}B, lsb=${n.lsbSuspicious}, anom=${n.anomalyCount}`;
    } else if (m.dInv < 1e-3 && m.dFull >= 0.05) {
      kind = 'xor_obfuscated';
      detail = `XOR / bitwise inversion (d_inv=${m.dInv.toFixed(6)}, d_full=${m.dFull.toFixed(4)})`;
    } else if (m.dInv < 1e-3 && m.dFull < 1e-3 && m.deltaThetaDeg >= 1.0) {
      kind = 'block_reordered';
      detail = `Block reorder / swap (d_full=${m.dFull.toFixed(6)}, Δθ=${m.deltaThetaDeg.toFixed(2)}°)`;
    }

    changes.push({ relPath: path, kind, oldSize: o.sizeBytes, newSize: n.sizeBytes, metrics: m, detail });
  }

  changes.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return { unchanged, added, removed, changed, newAlerts, changes };
}

export function decodeHqLog(u8) {
  if (u8.length < 16) throw new Error('HQSLOG01 truncated (< 16-byte header)');
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const magic = td.decode(u8.subarray(0, 8));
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

    records.push({
      index: i,
      timestampMs: Number(dv.getBigUint64(base, true)),
      streamOffset: Number(dv.getBigUint64(base + 8, true)),
      chunkLen: dv.getUint32(base + 16, true),
      sourceHash: dv.getUint32(base + 20, true),
      fp: decodeHqs1(fpBytes),
      noiseRatio: dv.getFloat32(base + 80, true),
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
