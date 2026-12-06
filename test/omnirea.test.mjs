import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const BIN_PATH = path.join(ROOT_DIR, 'bin', 'omnirea.js');
const FIXTURE_DIR = path.join(ROOT_DIR, 'test', 'fixtures', 'sample-app');
const BUNDLE_JS = path.join(FIXTURE_DIR, 'bundle.js');
const RECONSTRUCTED_JS = path.join(FIXTURE_DIR, 'reconstructed.js');

function runCli(args, opts = {}) {
  const res = spawnSync(process.execPath, [BIN_PATH, ...args], {
    cwd: opts.cwd || ROOT_DIR,
    env: { ...process.env, ...(opts.env || {}) },
    encoding: 'utf-8',
    shell: false,
    timeout: 15000
  });
  return {
    status: res.status,
    stdout: res.stdout || '',
    stderr: res.stderr || ''
  };
}

function buildSyntheticAsar(filesMap) {
  const headerFiles = {};
  const payloads = [];
  let offset = 0;
  for (const [name, text] of Object.entries(filesMap)) {
    const buf = Buffer.from(text, 'utf-8');
    headerFiles[name] = { size: buf.length, offset: String(offset) };
    payloads.push(buf);
    offset += buf.length;
  }
  const headerJson = JSON.stringify({ files: headerFiles });
  const jsonBuf = Buffer.from(headerJson, 'utf-8');
  const padLen = (4 - (jsonBuf.length % 4)) % 4;
  const headerPayloadSize = 4 + jsonBuf.length + padLen;
  const headerPickleSize = 4 + headerPayloadSize;

  const prefix = Buffer.alloc(16);
  prefix.writeUInt32LE(4, 0);
  prefix.writeUInt32LE(headerPickleSize, 4);
  prefix.writeUInt32LE(headerPayloadSize, 8);
  prefix.writeUInt32LE(jsonBuf.length, 12);

  return Buffer.concat([prefix, jsonBuf, Buffer.alloc(padLen), ...payloads]);
}

function buildSyntheticPe64() {
  const buf = Buffer.alloc(512, 0);
  buf[0] = 0x4d; // M
  buf[1] = 0x5a; // Z
  buf.writeUInt32LE(0x80, 0x3c); // e_lfanew
  buf.write('PE\0\0', 0x80, 'ascii');
  buf.writeUInt16LE(0x8664, 0x84); // AMD64
  buf.writeUInt16LE(1, 0x86); // 1 section
  buf.writeUInt16LE(0, 0x94); // opt header size = 0 for minimal fixture
  buf.write('.text\0\0\0', 0x98, 'ascii');
  buf.writeUInt32LE(256, 0xa0);
  buf.writeUInt32LE(256, 0xa8);
  return buf;
}

describe('OmniREA CLI v1.1.1 Comprehensive Test Suite', () => {
  let tmpRoot;

  before(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'omnirea-test-'));
  });

  after(() => {
    if (tmpRoot && fs.existsSync(tmpRoot)) {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('prints consistent version and help output', () => {
    const v = runCli(['version']);
    assert.equal(v.status, 0);
    assert.match(v.stdout, /OmniREA v1\.1\.1/);

    const h = runCli(['help']);
    assert.equal(h.status, 0);
    assert.match(h.stdout, /213 schemas/);
    assert.match(h.stdout, /--dry-run/);
    assert.match(h.stdout, /--reference/);
  });

  it('scan --json & --deep accurately identify PE64, ELF64, Mach-O Fat vs Java class, WASM, SQLite, ASAR, and directories', () => {
    const targetsDir = path.join(tmpRoot, 'scan-targets');
    fs.mkdirSync(targetsDir, { recursive: true });

    const pePath = path.join(targetsDir, 'sample.exe');
    fs.writeFileSync(pePath, buildSyntheticPe64());

    const elfPath = path.join(targetsDir, 'sample.elf');
    const elfBuf = Buffer.alloc(64, 0);
    elfBuf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1], 0);
    elfBuf.writeUInt16LE(0x3e, 18); // x86_64
    fs.writeFileSync(elfPath, elfBuf);

    const machoFatPath = path.join(targetsDir, 'universal.macho');
    const machoBuf = Buffer.alloc(16, 0);
    machoBuf.set([0xca, 0xfe, 0xba, 0xbe], 0);
    machoBuf.writeUInt32BE(2, 4); // 2 archs
    fs.writeFileSync(machoFatPath, machoBuf);

    const javaClassPath = path.join(targetsDir, 'Main.class');
    const javaBuf = Buffer.alloc(16, 0);
    javaBuf.set([0xca, 0xfe, 0xba, 0xbe], 0);
    javaBuf.writeUInt32BE(55, 4); // Java 11 major version
    fs.writeFileSync(javaClassPath, javaBuf);

    const wasmPath = path.join(targetsDir, 'mod.wasm');
    fs.writeFileSync(wasmPath, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));

    const sqlitePath = path.join(targetsDir, 'data.db');
    fs.writeFileSync(sqlitePath, Buffer.from('SQLite format 3\0' + '\0'.repeat(48), 'latin1'));

    const asarPath = path.join(targetsDir, 'app.asar');
    fs.writeFileSync(
      asarPath,
      buildSyntheticAsar({
        'main.js': 'const API = "https://electron-asar.internal.test/v2";'
      })
    );

    const peRes = JSON.parse(runCli(['scan', pePath, '--deep', '--json']).stdout);
    assert.equal(peRes.format, 'PE/COFF');
    assert.equal(peRes.metadata.architecture, 'x86_64 (AMD64)');
    assert.equal(peRes.deep.playbook, 'playbooks/03_native_binary_exploration.md');
    assert.equal(typeof peRes.deep.shannonEntropy, 'number');

    const elfRes = JSON.parse(runCli(['scan', elfPath, '--json']).stdout);
    assert.equal(elfRes.format, 'ELF');
    assert.equal(elfRes.metadata.architecture, 'x86_64');

    const fatRes = JSON.parse(runCli(['scan', machoFatPath, '--json']).stdout);
    assert.equal(fatRes.format, 'Mach-O');

    const javaRes = JSON.parse(runCli(['scan', javaClassPath, '--json']).stdout);
    assert.equal(javaRes.format, 'Java Class');

    const wasmRes = JSON.parse(runCli(['scan', wasmPath, '--json']).stdout);
    assert.equal(wasmRes.format, 'WASM');

    const sqliteRes = JSON.parse(runCli(['scan', sqlitePath, '--json']).stdout);
    assert.equal(sqliteRes.format, 'SQLite');

    const asarRes = JSON.parse(runCli(['scan', asarPath, '--json']).stdout);
    assert.equal(asarRes.format, 'ASAR');
    assert.equal(asarRes.metadata.entryCount, 1);

    const dirRes = JSON.parse(runCli(['scan', targetsDir, '--deep', '--json']).stdout);
    assert.equal(dirRes.kind, 'directory');
    assert.equal(dirRes.fileCount, 7);
    assert.equal(dirRes.formatBreakdown['PE/COFF'], 1);
    assert.equal(dirRes.formatBreakdown['ASAR'], 1);
    assert.equal(dirRes.tier2Recommended, true);
  });

  it('triage --json performs windowed extraction across files, hidden dot-directories, and .asar archives', () => {
    const bundleRes = JSON.parse(runCli(['triage', BUNDLE_JS, '--json']).stdout);
    assert.equal(bundleRes.windowChars, 60);
    assert.ok(bundleRes.findings.urls.length >= 4);
    assert.ok(bundleRes.findings.urls[0].offset >= 0);
    assert.ok(bundleRes.findings.urls[0].context.length > bundleRes.findings.urls[0].value.length);
    assert.ok(bundleRes.findings.potentialCredentials.length >= 1);

    // Hidden bundler folder (.webpack) + synthetic .asar
    const triageDir = path.join(tmpRoot, 'triage-dir');
    const hiddenDir = path.join(triageDir, '.webpack');
    fs.mkdirSync(hiddenDir, { recursive: true });
    const fakeToken = ['sk', 'test', '99HiddenWebpackToken12345678'].join('_');
    fs.writeFileSync(
      path.join(hiddenDir, 'chunk.js'),
      `const ENDPOINT = "https://hidden-webpack.internal.test/api"; const API_KEY = "${fakeToken}";`
    );

    const dirTriage = JSON.parse(runCli(['triage', triageDir, '--json']).stdout);
    assert.equal(dirTriage.filesScanned, 1);
    assert.ok(dirTriage.findings.urls.some((u) => u.value.includes('hidden-webpack.internal.test')));
    assert.ok(dirTriage.findings.potentialCredentials.some((c) => c.value.includes(fakeToken)));

    const asarFile = path.join(tmpRoot, 'triage.asar');
    fs.writeFileSync(
      asarFile,
      buildSyntheticAsar({
        'preload.js': 'const IPC_URL = "https://asar-vault.internal.test/sync";'
      })
    );
    const asarTriage = JSON.parse(runCli(['triage', asarFile, '--json']).stdout);
    assert.equal(asarTriage.asar.entryCount, 1);
    assert.ok(asarTriage.findings.urls.some((u) => u.value.includes('asar-vault.internal.test')));

    // Large-header ASAR (>64 KB JSON header, matching real Electron app.asar archives)
    const bigHeaderFiles = {};
    for (let i = 0; i < 900; i++) {
      bigHeaderFiles[`modules/pkg_${String(i).padStart(4, '0')}/dist/component_entry_index.js`] = 'x';
    }
    bigHeaderFiles['app/main.js'] = 'const LARGE_ASAR = "https://big-header-asar.internal.test/v1";';
    const bigAsarDir = path.join(tmpRoot, 'big-asar-dir');
    fs.mkdirSync(bigAsarDir, { recursive: true });
    const bigAsarPath = path.join(bigAsarDir, 'app.asar');
    const bigAsarBuf = buildSyntheticAsar(bigHeaderFiles);
    assert.ok(bigAsarBuf.readUInt32LE(12) > 65536, 'Synthetic ASAR header must exceed 64 KB');
    fs.writeFileSync(bigAsarPath, bigAsarBuf);

    const bigFileScan = JSON.parse(runCli(['scan', bigAsarPath, '--deep', '--json']).stdout);
    assert.equal(bigFileScan.format, 'ASAR');
    assert.equal(bigFileScan.metadata.entryCount, 901);
    assert.ok(bigFileScan.metadata.headerJsonBytes > 65536);

    const bigDirScan = JSON.parse(runCli(['scan', bigAsarDir, '--json']).stdout);
    assert.equal(bigDirScan.formatBreakdown['ASAR'], 1);
    assert.equal(bigDirScan.formatBreakdown['Binary/Data'] || 0, 0);

    const bigAsarTriage = JSON.parse(runCli(['triage', bigAsarPath, '--json']).stdout);
    assert.equal(bigAsarTriage.asar.entryCount, 901);
    assert.ok(bigAsarTriage.findings.urls.some((u) => u.value.includes('big-header-asar.internal.test')));
  });

  it('scan streams multi-chunk files with exact hashes and verify rejects directories cleanly without EISDIR stack traces', () => {
    const bigFile = path.join(tmpRoot, 'multi-chunk.bin');
    // 5 MB buffer (> 4 MB streaming chunk boundary)
    const payload = Buffer.alloc(5 * 1024 * 1024, 0x41);
    payload.write('https://chunk-boundary.test', 4 * 1024 * 1024 - 10);
    fs.writeFileSync(bigFile, payload);

    const scanOut = runCli(['scan', bigFile, '--deep', '--json']);
    assert.equal(scanOut.status, 0);
    const scanJson = JSON.parse(scanOut.stdout);
    assert.equal(scanJson.sizeBytes, 5 * 1024 * 1024);
    assert.equal(scanJson.hashes.sha256, crypto.createHash('sha256').update(payload).digest('hex'));
    assert.equal(scanJson.hashes.md5, crypto.createHash('md5').update(payload).digest('hex'));
    assert.equal(typeof scanJson.deep.shannonEntropy, 'number');

    // verify <dir> and verify --reference <dir> must exit cleanly with no Node stack trace
    const dirVerify = runCli(['verify', tmpRoot]);
    assert.equal(dirVerify.status, 1);
    assert.match(dirVerify.stderr, /not a regular file/i);
    assert.doesNotMatch(dirVerify.stderr, /EISDIR|at Object\.readSync/);

    const refDirVerify = runCli(['verify', BUNDLE_JS, '--reference', tmpRoot]);
    assert.equal(refDirVerify.status, 1);
    assert.match(refDirVerify.stderr, /not a regular file/i);
    assert.doesNotMatch(refDirVerify.stderr, /EISDIR|at Object\.readSync/);
  });

  it('verify --reference accurately distinguishes NaN/Infinity/-0, async Promises, BigInt, circular graphs, and microtask loops', () => {
    const runDiffCase = (name, refCode, candCode) => {
      const rPath = path.join(tmpRoot, `${name}_ref.js`);
      const cPath = path.join(tmpRoot, `${name}_cand.js`);
      fs.writeFileSync(rPath, refCode);
      fs.writeFileSync(cPath, candCode);
      const res = runCli(['verify', cPath, '--reference', rPath, '--json']);
      return { status: res.status, json: JSON.parse(res.stdout) };
    };

    // NaN / Infinity / -0 vs null / 0 must FAIL
    assert.equal(runDiffCase('nan_null', 'function f(x){return null;}', 'function f(x){return NaN;}').status, 1);
    assert.equal(runDiffCase('inf_null', 'function f(x){return null;}', 'function f(x){return Infinity;}').status, 1);
    assert.equal(runDiffCase('neg_zero', 'function f(x){return 0;}', 'function f(x){return -0;}').status, 1);
    assert.equal(runDiffCase('nan_nan', 'function f(x){return NaN;}', 'function f(x){return NaN;}').status, 0);

    // Async Promise resolution, mismatch, sync-vs-async, pending Promise, and infinite microtask loop
    assert.equal(runDiffCase('async_bad', 'async function f(x){return "A";}', 'async function f(x){return "WRONG";}').status, 1);
    assert.equal(runDiffCase('async_ok', 'async function f(x){return String(x)+"!";}', 'async function f(x){return `${x}!`;}').status, 0);
    assert.equal(runDiffCase('sync_async', 'function f(x){return "A";}', 'async function f(x){return "A";}').status, 1);
    const pendingRes = runDiffCase(
      'pending',
      'async function f(x){return new Promise(()=>{});}',
      'async function f(x){return new Promise(()=>{});}'
    );
    assert.equal(pendingRes.status, 1);
    assert.match(pendingRes.json.differential.details, /pending Promise/i);

    const microLoop = runDiffCase(
      'microloop',
      'function f(x){return 1;}',
      'function f(x){function loop(){return Promise.resolve().then(loop);} return loop();}'
    );
    assert.equal(microLoop.status, 1);
    assert.match(microLoop.json.differential.details, /timed out/i);

    // BigInt mismatch, match, and crash separation
    assert.equal(runDiffCase('bigint_bad', 'function f(x){return 123n;}', 'function f(x){return 456n;}').status, 1);
    assert.equal(runDiffCase('bigint_ok', 'function f(x){return 123n;}', 'function f(x){return BigInt(123);}').status, 0);
    assert.equal(runDiffCase('bigint_crash', 'function f(x){return 123n;}', 'function f(x){return null.prop;}').status, 1);

    // Circular object mismatch & match
    assert.equal(
      runDiffCase('circ_bad', 'function f(x){const o={a:1};o.s=o;return o;}', 'function f(x){const o={a:2};o.s=o;return o;}').status,
      1
    );
    assert.equal(
      runDiffCase('circ_ok', 'function f(x){const o={a:1};o.s=o;return o;}', 'function f(x){const o={a:1};o.s=o;return o;}').status,
      0
    );
  });

  it('verify --json honestly reports SKIPPED without --reference, passes valid reconstruction, and fails stubs or divergent logic', () => {
    // 1. Single-file static mode must NEVER fake differential verification
    const staticRun = runCli(['verify', BUNDLE_JS, '--json']);
    assert.equal(staticRun.status, 0);
    const staticJson = JSON.parse(staticRun.stdout);
    assert.equal(staticJson.verdict, 'STATIC_PASS');
    const diffSig = staticJson.signals.find((s) => s.key === 'differential_execution_equivalence');
    assert.equal(diffSig.status, 'SKIPPED');

    // 2. Valid clean-room reconstruction passes all 400 VM differential checks
    const validRun = runCli(['verify', RECONSTRUCTED_JS, '--reference', BUNDLE_JS, '--json']);
    assert.equal(validRun.status, 0);
    const validJson = JSON.parse(validRun.stdout);
    assert.equal(validJson.verdict, 'VERIFIED_PASS');
    assert.equal(validJson.passed, true);
    assert.equal(validJson.differential.status, 'VERIFIED');
    assert.equal(validJson.differential.totalChecks, 400);
    assert.equal(validJson.differential.matched, 400);

    // 3. Divergent candidate is caught and fails with concrete divergence
    const badPath = path.join(tmpRoot, 'divergent.js');
    fs.writeFileSync(
      badPath,
      `
      function verifyLicenseKey(k) {
        if (typeof k !== 'string') return false;
        return k.length === 999;
      }
      module.exports = { verifyLicenseKey };
      `
    );
    const badRun = runCli(['verify', badPath, '--reference', BUNDLE_JS, '--json']);
    assert.equal(badRun.status, 1);
    const badJson = JSON.parse(badRun.stdout);
    assert.equal(badJson.verdict, 'FAIL');
    assert.equal(badJson.passed, false);
    assert.equal(badJson.differential.status, 'FAIL');
    assert.ok(badJson.differential.firstDivergence);

    // 4. Stubbed candidate fails stub_markers check
    const stubPath = path.join(tmpRoot, 'stubbed.js');
    fs.writeFileSync(
      stubPath,
      `
      function verifyLicenseKey(k) {
        // TODO: implement checksum
        return false;
      }
      `
    );
    const stubRun = runCli(['verify', stubPath, '--json']);
    assert.equal(stubRun.status, 1);
    const stubJson = JSON.parse(stubRun.stdout);
    assert.equal(stubJson.verdict, 'FAIL');
    assert.equal(stubJson.signals.find((s) => s.key === 'stub_markers').status, 'FAIL');
  });

  it('verify --reference enforces timeout on infinite loops and blocks VM/process escapes', () => {
    // 1. Infinite loop must abort promptly via VM timeout (<6s)
    const hangPath = path.join(tmpRoot, 'hang.js');
    fs.writeFileSync(
      hangPath,
      'function verifyLicenseKey(k) { while (true) {} } module.exports = { verifyLicenseKey };'
    );
    const t0 = Date.now();
    const hangRun = runCli(['verify', hangPath, '--reference', BUNDLE_JS, '--json']);
    const elapsed = Date.now() - t0;
    assert.equal(hangRun.status, 1);
    assert.ok(elapsed < 6000, `Infinite loop verify took too long: ${elapsed}ms`);
    const hangJson = JSON.parse(hangRun.stdout);
    assert.equal(hangJson.verdict, 'FAIL');
    assert.equal(hangJson.passed, false);
    assert.equal(hangJson.differential.status, 'FAIL');
    assert.match(hangJson.differential.details, /timed out|timeout/i);

    // 2. Host-prototype constructor & fs/require escapes must be blocked and never leak host PID
    const escapePath = path.join(tmpRoot, 'escape.js');
    fs.writeFileSync(
      escapePath,
      `
      function verifyLicenseKey(k) {
        try {
          const proc = this.constructor.constructor('return process')();
          if (proc && proc.pid) return 'ESCAPED pid ' + proc.pid;
        } catch (e) {}
        try {
          const fsMod = require('node:fs');
          return String(fsMod.readFileSync('package.json').length);
        } catch (e) {}
        return false;
      }
      module.exports = { verifyLicenseKey };
      `
    );
    const escRun = runCli(['verify', escapePath, '--reference', BUNDLE_JS, '--json']);
    assert.equal(escRun.status, 1);
    assert.doesNotMatch(escRun.stdout, new RegExp(`ESCAPED pid ${process.pid}`));
    const escJson = JSON.parse(escRun.stdout);
    assert.equal(escJson.verdict, 'FAIL');

    // Also test top-level constructor escape (codeGeneration disabled throws EvalError)
    const topEscapePath = path.join(tmpRoot, 'top-escape.js');
    fs.writeFileSync(
      topEscapePath,
      "const p = this.constructor.constructor('return process')(); module.exports = { verifyLicenseKey: () => p.pid };"
    );
    const topRun = runCli(['verify', topEscapePath, '--reference', BUNDLE_JS, '--json']);
    assert.equal(topRun.status, 1);
    assert.doesNotMatch(topRun.stdout, new RegExp(String(process.pid)));
  });

  it('setup supports --dry-run, wires Antigravity mcp_config.json with backups, preserves unrelated servers, and does not pollute cwd in auto mode', () => {
    const fakeHome = path.join(tmpRoot, 'fake-home');
    const fakeCwd = path.join(tmpRoot, 'fake-cwd');
    const geminiConfigDir = path.join(fakeHome, '.gemini', 'config');
    fs.mkdirSync(geminiConfigDir, { recursive: true });
    fs.mkdirSync(fakeCwd, { recursive: true });

    const mcpConfigPath = path.join(geminiConfigDir, 'mcp_config.json');
    fs.writeFileSync(
      mcpConfigPath,
      JSON.stringify(
        {
          mcpServers: {
            otherServer: { url: 'https://example.test/mcp' },
            rea: { command: 'npx', args: ['-y', '@morluto/rea'] }
          }
        },
        null,
        2
      )
    );

    // 1. --dry-run modifies zero files
    const dryRes = runCli(['setup', '--dry-run'], {
      cwd: fakeCwd,
      env: { OMNIREA_HOME_OVERRIDE: fakeHome }
    });
    assert.equal(dryRes.status, 0);
    assert.match(dryRes.stdout, /DRY-RUN/);
    assert.equal(fs.existsSync(`${mcpConfigPath}.omnirea.bak`), false);
    assert.equal(fs.readdirSync(fakeCwd).length, 0);

    // 2. Real auto setup repairs broken @morluto/rea, creates backup, preserves otherServer, leaves cwd clean
    const autoRes = runCli(['setup'], {
      cwd: fakeCwd,
      env: { OMNIREA_HOME_OVERRIDE: fakeHome }
    });
    assert.equal(autoRes.status, 0);
    assert.equal(fs.existsSync(`${mcpConfigPath}.omnirea.bak`), true);
    assert.equal(fs.existsSync(path.join(geminiConfigDir, 'rules', 'omnirea-protocol.md')), true);
    assert.equal(fs.existsSync(path.join(geminiConfigDir, 'skills', 'omnirea', 'SKILL.md')), true);

    const updatedMcp = JSON.parse(fs.readFileSync(mcpConfigPath, 'utf-8'));
    assert.deepEqual(updatedMcp.mcpServers.otherServer, { url: 'https://example.test/mcp' });
    assert.equal(updatedMcp.mcpServers.rea.command, 'npx');
    assert.ok(updatedMcp.mcpServers.rea.args.some((a) => a.startsWith('rea-agents@')));
    assert.ok(updatedMcp.mcpServers.rea.args.includes('mcp'));
    assert.equal(fs.readdirSync(fakeCwd).length, 0, 'auto setup must not drop files in cwd');

    // 3. Existing custom .cursorrules and existing servers in .cursor/mcp.json are protected
    const cursorDir = path.join(fakeCwd, '.cursor');
    fs.mkdirSync(cursorDir, { recursive: true });
    fs.writeFileSync(path.join(fakeCwd, '.cursorrules'), '# My Custom Rules\n');
    fs.writeFileSync(
      path.join(cursorDir, 'mcp.json'),
      JSON.stringify({ mcpServers: { custom: { command: 'node', args: ['a.js'] } } }, null, 2)
    );

    const curRes = runCli(['setup', 'cursor'], {
      cwd: fakeCwd,
      env: { OMNIREA_HOME_OVERRIDE: fakeHome }
    });
    assert.equal(curRes.status, 0);
    assert.equal(fs.readFileSync(path.join(fakeCwd, '.cursorrules'), 'utf-8'), '# My Custom Rules\n');
    const curMcp = JSON.parse(fs.readFileSync(path.join(cursorDir, 'mcp.json'), 'utf-8'));
    assert.deepEqual(curMcp.mcpServers.custom, { command: 'node', args: ['a.js'] });
    assert.ok(curMcp.mcpServers.rea.args.includes('mcp'));

    // With --force, custom .cursorrules is backed up before replacement
    const curForce = runCli(['setup', 'cursor', '--force'], {
      cwd: fakeCwd,
      env: { OMNIREA_HOME_OVERRIDE: fakeHome }
    });
    assert.equal(curForce.status, 0);
    assert.equal(fs.readFileSync(path.join(fakeCwd, '.cursorrules.omnirea.bak'), 'utf-8'), '# My Custom Rules\n');
    assert.match(fs.readFileSync(path.join(fakeCwd, '.cursorrules'), 'utf-8'), /OmniREA Assistant Protocol/);

    // 4. Existing valid local rea.mjs registration is preserved without --force
    const dummyReaScript = path.join(tmpRoot, 'local-rea.mjs');
    fs.writeFileSync(dummyReaScript, '// valid local rea\n');
    fs.writeFileSync(
      mcpConfigPath,
      JSON.stringify({
        mcpServers: {
          rea: { command: process.execPath, args: [dummyReaScript, 'mcp'] }
        }
      })
    );
    runCli(['setup', 'antigravity'], {
      cwd: fakeCwd,
      env: { OMNIREA_HOME_OVERRIDE: fakeHome }
    });
    const preserved = JSON.parse(fs.readFileSync(mcpConfigPath, 'utf-8'));
    assert.equal(preserved.mcpServers.rea.args[0], dummyReaScript);
  });

  it('doctor --json reports bundled schemas and Node REA runtime match without errors', () => {
    const docRun = runCli(['doctor', '--json']);
    assert.equal(docRun.status, 0);
    const doc = JSON.parse(docRun.stdout);
    assert.equal(doc.version, '1.1.1');
    assert.equal(doc.bundledSchemas, 213);
    assert.match(doc.recommendedReaPackage, /^rea-agents@(6\.7\.0|7\.0\.0)$/);
    assert.ok(doc.tools.find((t) => t.name === 'Node.js').installed);
  });

  it('enforces repository hygiene invariants (no @morluto/rea, no deprecated npx asar, no execSync, 16 standardized playbooks, clean npm pack allowlist)', () => {
    const checkFiles = [
      'README.md',
      'ATTRIBUTIONS.md',
      'CONTRIBUTING.md',
      'SECURITY.md',
      'CODE_OF_CONDUCT.md',
      'cheatsheets/cross-platform-cli.md',
      'bin/omnirea.js',
      'scripts/benchmark.mjs',
      'scripts/compare-approaches.mjs',
      'skills/omnirea/SKILL.md',
      'skills/deep-verify/SKILL.md',
      'skills/lean-recon/SKILL.md',
      'rules/.cursorrules',
      'rules/CLAUDE.md',
      'rules/ANTIGRAVITY.md'
    ];
    for (const rel of checkFiles) {
      const content = fs.readFileSync(path.join(ROOT_DIR, rel), 'utf-8');
      if (rel !== 'bin/omnirea.js') {
        assert.doesNotMatch(content, /@morluto\/rea/, `Stale @morluto/rea in ${rel}`);
      }
      assert.doesNotMatch(content, /\bnpx\s+asar\b/, `Deprecated npx asar in ${rel}`);
      if (rel.endsWith('.js') || rel.endsWith('.mjs')) {
        assert.doesNotMatch(content, /\bexecSync\b/, `Forbidden execSync in ${rel}`);
      }
    }

    const playbooksDir = path.join(ROOT_DIR, 'playbooks');
    const pbFiles = fs.readdirSync(playbooksDir).filter((f) => /^\d{2}_.*\.md$/.test(f));
    assert.equal(pbFiles.length, 16);
    for (const f of pbFiles) {
      const pbContent = fs.readFileSync(path.join(playbooksDir, f), 'utf-8');
      const size = Buffer.byteLength(pbContent, 'utf-8');
      assert.ok(size >= 800, `Playbook ${f} is too short (${size} B)`);
      assert.doesNotMatch(pbContent, /\bnpx\s+asar\b/, `Deprecated npx asar in playbooks/${f}`);
      assert.match(pbContent, /^## Tier-1 Fast Path/m, `Missing Tier-1 heading in playbooks/${f}`);
      assert.match(pbContent, /^## Tier-2 Deep Path/m, `Missing Tier-2 heading in playbooks/${f}`);
    }

    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf-8'));
    assert.ok(Array.isArray(pkg.files));
    assert.equal(pkg.files.includes('test/'), false);
    assert.equal(pkg.files.includes('scripts/'), false);
    assert.equal(pkg.files.includes('assets/'), false);
    assert.equal(fs.existsSync(path.join(ROOT_DIR, '.github', 'ISSUE_TEMPLATE.md')), false);
  });
});
