# `ANYCRUDE/hq-inspector`

Zero-backend, 100% client-side visual inspector for **HQ-Sphere** binary artifacts (`.hqsnap` directory integrity snapshots and `.hqlog` streaming telemetry logs).

- **Live Web App:** https://anycrude.github.io/hq-inspector/
- **Zero uploads:** All IEEE CRC32 verification, `HQSNAP01`/`HQSLOG01` binary decoding, `HQS1` algebraic diffing (`d_inv`, `Δθ`), and SVG timeline rendering run locally in browser memory.
- **Zero dependencies:** Pure ES module `DataView` decoder (`docs/decoder.js`) + Swiss-editorial Light/Dark OKLCH UI (`docs/index.html`, EN/RU).

## Features
- **Single `.hqsnap` Audit:** Inspect every file's 56-byte `HQS1` energies, noise ratio, media format, EOF trailers, and LSB steganography alerts with instant search/filter.
- **Two `.hqsnap` Algebraic Diff:** Drop `v1.hqsnap` and `v2.hqsnap` to highlight `XOR_OBF`, `REORDER` (block swaps via quaternion angle `Δθ`), `NEW ALERT`, `ADDED`, and `REMOVED`.
- **`.hqlog` Stream Timeline:** Interactive SVG entropy curve with 90% burst threshold and markers for `ENCRYPTION_BURST`, `EMBEDDED_ANOMALY`, and `STRUCTURAL_SHIFT`.
- **1-Click Built-In Live Demos:** Try real `hqs`-generated artifacts right from the browser (`docs/demo/`).

## Generate Artifacts with `hqs`
Install `hqs` from [**`ANYCRUDE/pg_hqsphere`**](https://github.com/ANYCRUDE/pg_hqsphere/releases):
```bash
hqs snapshot ./repo --out v1.hqsnap
cat stream.bin | hqs watch --out traffic.hqlog --source eth0
```

## License
Dual-licensed under **GNU AGPL-3.0** (`LICENSE`) or the **HQ-Sphere Commercial License**.
