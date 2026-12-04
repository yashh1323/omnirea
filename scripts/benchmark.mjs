import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

const omnireaBin = path.join(rootDir, 'bin', 'omnirea.js');
const mcpDir = path.join(rootDir, 'mcp', 'rea');
const fixtureBundle = path.join(rootDir, 'test', 'fixtures', 'sample-app', 'bundle.js');
const fixtureReconstructed = path.join(rootDir, 'test', 'fixtures', 'sample-app', 'reconstructed.js');

const formatInt = (n) => new Intl.NumberFormat('en-US').format(n);
const estTokens4B = (bytes) => Math.round(bytes / 4);

function runTimedJson(args, passes = 5) {
  // Warm-up
  const warm = execFileSync(process.execPath, [omnireaBin, ...args], {
    encoding: 'utf-8',
    maxBuffer: 10 * 1024 * 1024
  });
  JSON.parse(warm);

  const times = [];
  let payloadBytes = 0;
  let parsed = null;
  for (let i = 0; i < passes; i++) {
    const start = performance.now();
    const out = execFileSync(process.execPath, [omnireaBin, ...args], {
      encoding: 'utf-8',
      maxBuffer: 10 * 1024 * 1024
    });
    const end = performance.now();
    parsed = JSON.parse(out);
    payloadBytes = Buffer.byteLength(out, 'utf-8');
    times.push(end - start);
  }
  const avgMs = Number((times.reduce((a, b) => a + b, 0) / times.length).toFixed(1));
  return { avgMs, payloadBytes, parsed };
}

console.log('====================================================');
console.log('   OmniREA Local Machine Benchmark Suite (JSON Mode)');
console.log('====================================================\n');

// 1. Bundled Input Schema Catalog Overhead
const schemaFiles = fs.existsSync(mcpDir)
  ? fs.readdirSync(mcpDir).filter((f) => f.endsWith('.json'))
  : [];
let totalSchemaBytes = 0;
for (const file of schemaFiles) {
  totalSchemaBytes += fs.statSync(path.join(mcpDir, file)).size;
}
const schemaKb = (totalSchemaBytes / 1024).toFixed(1);
const schemaEstTokens = estTokens4B(totalSchemaBytes);

console.log(`[1] Bundled REA Input Schema Catalog (mcp/rea/*.json):`);
console.log(`    - Schemas Found: ${schemaFiles.length} tool definitions`);
console.log(`    - Total JSON Size: ${schemaKb} KB (${formatInt(totalSchemaBytes)} bytes)`);
console.log(`    - Est. Tokens (@ 4 B/tok): ~${formatInt(schemaEstTokens)} tokens`);
console.log(`    - OmniREA Tier-1 Upfront Schema Injection: 0 bytes (0 tokens)\n`);

// 2. Binary Scan Benchmark (cmd.exe on Windows, or node executable fallback)
let targetBinary = 'C:\\Windows\\System32\\cmd.exe';
if (!fs.existsSync(targetBinary)) {
  targetBinary = process.execPath;
}
const binarySizeKb = (fs.statSync(targetBinary).size / 1024).toFixed(1);
const scanRes = runTimedJson(['scan', targetBinary, '--json'], 5);

console.log(`[2] Tier-1 Binary Scan (--json):`);
console.log(`    - Target: ${targetBinary} (${binarySizeKb} KB)`);
console.log(`    - 5-pass Average Latency: ${scanRes.avgMs} ms`);
console.log(`    - Valid JSON Payload: ${formatInt(scanRes.payloadBytes)} bytes (~${formatInt(estTokens4B(scanRes.payloadBytes))} est. tokens)\n`);

// 3. Windowed Triage Benchmark (bundle.js)
const triageRes = runTimedJson(['triage', fixtureBundle, '--json'], 5);

console.log(`[3] Tier-1 Windowed Triage (--json):`);
console.log(`    - Target: ${path.relative(rootDir, fixtureBundle)}`);
console.log(`    - 5-pass Average Latency: ${triageRes.avgMs} ms`);
console.log(`    - Valid JSON Payload: ${formatInt(triageRes.payloadBytes)} bytes (~${formatInt(estTokens4B(triageRes.payloadBytes))} est. tokens)\n`);

// 4. Tier-2 Differential Parity Verification Benchmark (200 vectors/function = 400 checks)
const verifyRes = runTimedJson(
  ['verify', fixtureReconstructed, '--reference', fixtureBundle, '--json'],
  5
);

console.log(`[4] Tier-2 Parity Verify + Live VM Differential Fuzzing (--json):`);
console.log(`    - Candidate vs Reference: reconstructed.js vs bundle.js`);
console.log(`    - Verdict: ${verifyRes.parsed.verdict} (${verifyRes.parsed.differential.matched}/${verifyRes.parsed.differential.totalChecks} VM vectors)`);
console.log(`    - 5-pass Average Latency: ${verifyRes.avgMs} ms`);
console.log(`    - Valid JSON Payload: ${formatInt(verifyRes.payloadBytes)} bytes\n`);

console.log('====================================================');
console.log('   Benchmark Summary (100% Local JSON Measurements)');
console.log('====================================================');
console.log(`| Operation & Target | Measured Latency (5-pass avg) | Valid JSON Payload | Est. Tokens (@ 4 B/tok) |`);
console.log(`| :--- | :---: | :---: | :---: |`);
console.log(`| **Bundled REA Input Schemas (${schemaFiles.length} tools)** | N/A (Static disk catalog) | ${formatInt(totalSchemaBytes)} B (${schemaKb} KB) | ~${formatInt(schemaEstTokens)} |`);
console.log(`| **OmniREA \`scan --json\` (${path.basename(targetBinary)})** | **${scanRes.avgMs} ms** | **${formatInt(scanRes.payloadBytes)} B** | ~${formatInt(estTokens4B(scanRes.payloadBytes))} |`);
console.log(`| **OmniREA \`triage --json\` (bundle.js)** | **${triageRes.avgMs} ms** | **${formatInt(triageRes.payloadBytes)} B** | ~${formatInt(estTokens4B(triageRes.payloadBytes))} |`);
console.log(`| **OmniREA \`verify --reference --json\` (400 VM checks)** | **${verifyRes.avgMs} ms** | **${formatInt(verifyRes.payloadBytes)} B** | ~${formatInt(estTokens4B(verifyRes.payloadBytes))} |`);
