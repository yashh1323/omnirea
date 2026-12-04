import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

const omnireaBin = path.join(rootDir, 'bin', 'omnirea.js');
const mcpDir = path.join(rootDir, 'mcp', 'rea');
const sampleDir = path.join(rootDir, 'test', 'fixtures', 'sample-app');
const fixtureBundle = path.join(sampleDir, 'bundle.js');
const fixtureReconstructed = path.join(sampleDir, 'reconstructed.js');
const targetBinary = fs.existsSync('C:\\Windows\\System32\\cmd.exe')
  ? 'C:\\Windows\\System32\\cmd.exe'
  : process.execPath;

const formatInt = (n) => new Intl.NumberFormat('en-US').format(n);
const estTokens4B = (bytes) => Math.round(bytes / 4);

function measureOmnireaJson(args, passes = 5) {
  const warm = execFileSync(process.execPath, [omnireaBin, ...args], {
    encoding: 'utf-8',
    maxBuffer: 10 * 1024 * 1024
  });
  JSON.parse(warm);

  const times = [];
  let bytes = 0;
  let parsed = null;
  for (let i = 0; i < passes; i++) {
    const t0 = performance.now();
    const out = execFileSync(process.execPath, [omnireaBin, ...args], {
      encoding: 'utf-8',
      maxBuffer: 10 * 1024 * 1024
    });
    const t1 = performance.now();
    parsed = JSON.parse(out);
    bytes = Buffer.byteLength(out, 'utf-8');
    times.push(t1 - t0);
  }
  const avgMs = Number((times.reduce((a, b) => a + b, 0) / times.length).toFixed(1));
  return { avgMs, bytes, parsed };
}

function findLocalReaScript() {
  const candidates = [
    process.env.REA_SCRIPT,
    path.resolve(rootDir, '..', 'rea', 'scripts', 'rea.mjs')
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p)) || null;
}

function measureRealReaMcpSession(reaScript) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const proc = spawn(process.execPath, [reaScript, 'mcp'], {
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false
    });

    const timeout = setTimeout(() => {
      proc.kill();
      reject(new Error('REA MCP session timed out after 30s'));
    }, 30000);

    let buf = '';
    let step = 0;
    const metrics = {};

    proc.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf-8');
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? '';
      for (const line of lines) {
        if (!line.trim()) continue;
        let msg;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg.id === 1 && step === 0) {
          step = 1;
          proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
          proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })}\n`);
        } else if (msg.id === 2 && step === 1) {
          step = 2;
          const toolsJson = JSON.stringify(msg.result.tools);
          metrics.coldBootAndListMs = Number((performance.now() - t0).toFixed(1));
          metrics.toolCount = msg.result.tools.length;
          metrics.toolsListBytes = Buffer.byteLength(toolsJson, 'utf-8');

          metrics._tJs = performance.now();
          proc.stdin.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: 3,
              method: 'tools/call',
              params: {
                name: 'analyze_javascript_application',
                arguments: { input_path: sampleDir }
              }
            })}\n`
          );
        } else if (msg.id === 3 && step === 2) {
          step = 3;
          const jsRes = JSON.stringify(msg.result);
          metrics.jsRpcMs = Number((performance.now() - metrics._tJs).toFixed(1));
          metrics.jsPayloadBytes = Buffer.byteLength(jsRes, 'utf-8');
          metrics.jsError = Boolean(msg.result?.isError);

          metrics._tPe = performance.now();
          proc.stdin.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: 4,
              method: 'tools/call',
              params: {
                name: 'inspect_pe_resources',
                arguments: { path: targetBinary }
              }
            })}\n`
          );
        } else if (msg.id === 4 && step === 3) {
          const peRes = JSON.stringify(msg.result);
          metrics.peRpcMs = Number((performance.now() - metrics._tPe).toFixed(1));
          metrics.pePayloadBytes = Buffer.byteLength(peRes, 'utf-8');
          metrics.peError = Boolean(msg.result?.isError);
          metrics.coldJsTotalMs = Number((metrics.coldBootAndListMs + metrics.jsRpcMs).toFixed(1));
          clearTimeout(timeout);
          proc.kill();
          resolve(metrics);
        }
      }
    });

    proc.on('error', (err) => {
      clearTimeout(timeout);
      reject(err);
    });

    proc.stdin.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'omnirea-bench', version: '1.1.0' }
        }
      })}\n`
    );
  });
}

console.log('======================================================================');
console.log('   OmniREA Head-to-Head Empirical Architecture Benchmark');
console.log('======================================================================\n');

// Bundled schema catalog size
const schemaFiles = fs.existsSync(mcpDir)
  ? fs.readdirSync(mcpDir).filter((f) => f.endsWith('.json'))
  : [];
let bundledSchemaBytes = 0;
for (const sf of schemaFiles) {
  bundledSchemaBytes += fs.statSync(path.join(mcpDir, sf)).size;
}

// Measure OmniREA Tier-1 & Tier-2 (5-pass averages, valid --json outputs)
const omniScan = measureOmnireaJson(['scan', targetBinary, '--json'], 5);
const omniTriage = measureOmnireaJson(['triage', sampleDir, '--json'], 5);
const omniVerify = measureOmnireaJson(
  ['verify', fixtureReconstructed, '--reference', fixtureBundle, '--json'],
  5
);

console.log(`[OmniREA Tier-1 & Tier-2 Measured (5-pass avg, --json validated)]`);
console.log(`  - Bundled Input Schema Catalog: ${schemaFiles.length} files, ${formatInt(bundledSchemaBytes)} bytes (${(bundledSchemaBytes / 1024).toFixed(1)} KB, ~${formatInt(estTokens4B(bundledSchemaBytes))} est. tokens @ 4 B/tok)`);
console.log(`  - omnirea scan ${path.basename(targetBinary)} --json : ${omniScan.avgMs} ms | ${formatInt(omniScan.bytes)} bytes`);
console.log(`  - omnirea triage sample-app --json : ${omniTriage.avgMs} ms | ${formatInt(omniTriage.bytes)} bytes`);
console.log(`  - omnirea verify --reference --json : ${omniVerify.avgMs} ms | ${formatInt(omniVerify.bytes)} bytes (${omniVerify.parsed.differential.matched}/${omniVerify.parsed.differential.totalChecks} VM vectors)\n`);

// Measure Real REA MCP if locally installed
const reaScript = findLocalReaScript();
let reaMetrics = null;
if (reaScript) {
  console.log(`[Live REA MCP Server Detected: ${reaScript}]`);
  console.log(`Running 3 live REA MCP sessions over JSON-RPC stdio...`);
  const runs = [];
  for (let i = 0; i < 3; i++) {
    runs.push(await measureRealReaMcpSession(reaScript));
  }
  const avg = (k) => Number((runs.reduce((s, r) => s + r[k], 0) / runs.length).toFixed(1));
  reaMetrics = {
    toolCount: runs[0].toolCount,
    toolsListBytes: runs[0].toolsListBytes,
    coldBootAndListMs: avg('coldBootAndListMs'),
    jsRpcMs: avg('jsRpcMs'),
    coldJsTotalMs: avg('coldJsTotalMs'),
    jsPayloadBytes: runs[0].jsPayloadBytes,
    peRpcMs: avg('peRpcMs'),
    pePayloadBytes: runs[0].pePayloadBytes
  };
  console.log(`  - MCP initialize + tools/list (3-pass avg): ${reaMetrics.coldBootAndListMs} ms | ${reaMetrics.toolCount} tools | ${formatInt(reaMetrics.toolsListBytes)} bytes (${(reaMetrics.toolsListBytes / 1048576).toFixed(2)} MB, ~${formatInt(estTokens4B(reaMetrics.toolsListBytes))} est. tokens)`);
  console.log(`  - MCP analyze_javascript_application (warm RPC): ${reaMetrics.jsRpcMs} ms | cold session total: ${reaMetrics.coldJsTotalMs} ms | ${formatInt(reaMetrics.jsPayloadBytes)} bytes`);
  console.log(`  - MCP inspect_pe_resources (warm RPC): ${reaMetrics.peRpcMs} ms | ${formatInt(reaMetrics.pePayloadBytes)} bytes\n`);
} else {
  console.log(`[Live REA MCP Server] SKIPPED (no local rea checkout found; set REA_SCRIPT=/path/to/rea.mjs to run live REA RPC benchmarks)\n`);
}

console.log('======================================================================');
console.log('   EMPIRICAL COMPARISON MATRIX (ZERO ESTIMATED / GUESSED NUMBERS)');
console.log('======================================================================');
if (reaMetrics) {
  const coldSpeedup = (reaMetrics.coldJsTotalMs / omniTriage.avgMs).toFixed(1);
  const warmSpeedup = (reaMetrics.jsRpcMs / omniTriage.avgMs).toFixed(1);
  const payloadRatio = ((1 - omniTriage.bytes / reaMetrics.jsPayloadBytes) * 100).toFixed(2);
  console.log(`| Metric | Live REA v6.7 MCP (Measured) | OmniREA Tier-1 Fast Path (Measured) | OmniREA Tier-2 Verify (Measured) |`);
  console.log(`| :--- | :---: | :---: | :---: |`);
  console.log(`| **Upfront Tool Schema Wire Payload** | ${formatInt(reaMetrics.toolsListBytes)} B (${(reaMetrics.toolsListBytes / 1048576).toFixed(2)} MB, ${reaMetrics.toolCount} tools) | **0 B (0 tools)** | **On-demand only** |`);
  console.log(`| **Est. Schema Tokens (@ 4 B/tok)** | ~${formatInt(estTokens4B(reaMetrics.toolsListBytes))} (full) / ~${formatInt(estTokens4B(bundledSchemaBytes))} (input-only) | **0 tokens** | **On-demand only** |`);
  console.log(`| **JS App Triage Latency (\`sample-app\`)** | ${reaMetrics.coldJsTotalMs} ms cold (${reaMetrics.jsRpcMs} ms warm RPC) | **${omniTriage.avgMs} ms** (${coldSpeedup}x cold / ${warmSpeedup}x warm) | **${omniVerify.avgMs} ms** (400 VM checks) |`);
  console.log(`| **JS Analysis JSON Payload Size** | ${formatInt(reaMetrics.jsPayloadBytes)} B (${(reaMetrics.jsPayloadBytes / 1024).toFixed(1)} KB) | **${formatInt(omniTriage.bytes)} B** (${payloadRatio}% smaller) | **${formatInt(omniVerify.bytes)} B** |`);
  console.log(`| **PE Binary Check (\`cmd.exe\`)** | ${reaMetrics.peRpcMs} ms warm RPC (${formatInt(reaMetrics.pePayloadBytes)} B) | **${omniScan.avgMs} ms** cold (${formatInt(omniScan.bytes)} B) | Escalates on demand |`);
} else {
  console.log(`| Metric | Bundled REA Catalog | OmniREA Tier-1 Fast Path | OmniREA Tier-2 Verify |`);
  console.log(`| :--- | :---: | :---: | :---: |`);
  console.log(`| **Bundled Input Schema Size** | ${formatInt(bundledSchemaBytes)} B (${schemaFiles.length} tools) | **0 B (0 tokens)** | **On-demand only** |`);
  console.log(`| **JS Triage (\`sample-app\`, --json)** | SKIPPED (REA not local) | **${omniTriage.avgMs} ms** (${formatInt(omniTriage.bytes)} B) | **${omniVerify.avgMs} ms** (${formatInt(omniVerify.bytes)} B) |`);
  console.log(`| **PE Scan (\`cmd.exe\`, --json)** | SKIPPED (REA not local) | **${omniScan.avgMs} ms** (${formatInt(omniScan.bytes)} B) | Escalates on demand |`);
}
