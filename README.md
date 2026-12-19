# `ANYCRUDE/hq-inspector`

Browser viewer for **HQ-Sphere** binary artifacts (`.hqsnap` structural directory snapshots and `.hqlog` streaming telemetry logs).

- **Live Web App:** https://anycrude.github.io/hq-inspector/
- **File processing** All IEEE CRC32 verification, `HQSNAP01`/`HQSNAP02`/`HQSLOG01` binary decoding, `HQS1` algebraic diffing (`d_inv`, `Δθ`), and SVG timeline rendering run locally in browser memory.
- **Implementation** Pure ES module `DataView` decoder (`docs/decoder.js`) + Swiss-editorial Light/Dark OKLCH UI (`docs/index.html`, EN/RU).

## Reading results

- Open a single `.hqsnap` to filter by path, media or rule ID (`HQ001`–`HQ004`). A skipped file has no measurements. Sizes use powers of 1024 (KiB, MiB). WAV metadata reports sample rate in Hz and channel count.
- Choose two snapshots in baseline-first order. Structural matches do not establish byte equality. Inversion and reorder labels indicate possible explanations. New high alerts include an additional high rule or an increased non-media anomaly count. A coverage gap can coincide with a new alert.
- Open a `.hqlog` to see the noise share and alert flags for each complete 96-byte record. An incomplete tail is reported separately. A bad checksum in a complete record stops decoding. A burst flag alone cannot distinguish compression from encryption.
- Tables show 100 rows per page. The overview graph uses at most 900 points and prioritizes alerts. Decoding still holds the artifact and all records in memory. Integers outside JavaScript’s safe range are rejected. CRC32 is a corruption check, not authentication.

## Local verification

Run in the Inspector checkout with Node.js 22.12+ and a locally built `hqs` on your PATH.

```bash
node tests/compatibility.mjs
hqs diff docs/demo/release_v1.hqsnap docs/demo/release_v2.hqsnap --json > diff.json
node tests/compatibility.mjs docs/demo/release_v1.hqsnap docs/demo/release_v2.hqsnap diff.json
```

## Generate Artifacts with `hqs`
Install `hqs` from [**`ANYCRUDE/pg_hqsphere`**](https://github.com/ANYCRUDE/pg_hqsphere/releases):
```bash
hqs snapshot ./repo --out v1.hqsnap
hqs watch stream.bin --out traffic.hqlog --source eth0
```

## License
Dual-licensed under **GNU AGPL-3.0** (`LICENSE`) or the **HQ-Sphere Commercial License**.

## HQSNAP01 and HQSNAP02

Inspector parses files in the browser. The page requests external fonts. Uploaded reports may reveal filenames, sizes, fingerprints and alert metadata.

HQS1 (56 bytes) can match even for A → D. Two HQSNAP02 snapshots also require equal SHA-256 digests for unchanged_count. With two HQSNAP01 files this count remains structural. With mixed versions it is zero. Check byte_verified_unchanged_count and unanalyzed_count separately. Only new High alerts make diff --strict return 2. CRC32 detects accidental corruption. Trust the snapshot source before relying on stored digests.

Inspector разбирает файлы в браузере. Страница запрашивает внешние шрифты. При отправке отчётов можно раскрыть имена файлов, размеры, отпечатки и сведения о сигналах.

Даже при замене A → D отпечаток HQS1 (56 байт) может совпасть. Для двух HQSNAP02 счётчик unchanged_count требует также совпадения SHA-256. Для двух HQSNAP01 он учитывает структуру, для разных версий равен нулю. Отдельно смотрите byte_verified_unchanged_count и unanalyzed_count. Только новые сигналы High дают код 2 в diff --strict. CRC32 выявляет случайные повреждения. Прежде чем доверять сохранённым хешам, проверьте источник снимков.
