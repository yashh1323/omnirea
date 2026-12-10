#!/usr/bin/env node

/**
 * OmniREA CLI: Autonomous Two-Tier Reverse Engineering Toolkit
 * Consolidating Lean CLI Recon, REAP Domain Playbooks, REA MCP Tooling, and ReAgent Parity Verification.
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const VERSION = '1.1.2';
const REA_COMPAT_VERSION = '6.7.0';
const REA_LATEST_VERSION = '7.0.0';

function getHomeDir() {
  return process.env.OMNIREA_HOME_OVERRIDE || os.homedir();
}

function getBundledSchemaCount() {
  const mcpDir = path.join(ROOT_DIR, 'mcp', 'rea');
  if (!fs.existsSync(mcpDir)) return 0;
  return fs.readdirSync(mcpDir).filter((f) => f.endsWith('.json')).length;
}

function parseNodeVersion(verStr = process.versions.node) {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(String(verStr || '').trim());
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) };
}

function satisfiesRea7(verStr = process.versions.node) {
  const v = parseNodeVersion(verStr);
  if (!v) return false;
  if (v.major === 22) return v.minor > 23 || (v.minor === 23 && v.patch >= 4);
  if (v.major === 24) return v.minor > 22 || (v.minor === 22 && v.patch >= 1);
  if (v.major > 26) return true;
  if (v.major === 26) return v.minor > 12 || (v.minor === 12 && v.patch >= 1);
  return false;
}

function satisfiesRea6(verStr = process.versions.node) {
  const v = parseNodeVersion(verStr);
  if (!v) return false;
  if (v.major === 22) return v.minor >= 19;
  if (v.major === 24) return v.minor >= 11;
  return v.major >= 26;
}

function resolveReaMcpServer(opts = {}) {
  const nodeVersion = opts.nodeVersion || process.versions.node;
  const version =
    opts.reaVersion ||
    (satisfiesRea7(nodeVersion) ? REA_LATEST_VERSION : REA_COMPAT_VERSION);
  const pkgSpec = `rea-agents@${version}`;
  const compatible =
    version.startsWith('7.') ? satisfiesRea7(nodeVersion) : satisfiesRea6(nodeVersion);
  return {
    version,
    pkgSpec,
    compatible,
    nodeVersion,
    serverEntry: {
      command: 'npx',
      args: ['-y', pkgSpec, 'mcp']
    }
  };
}

function isExistingReaConfigValid(entry) {
  if (!entry || typeof entry !== 'object') return false;
  if (typeof entry.command !== 'string' || !Array.isArray(entry.args)) return false;
  if (entry.args.some((a) => typeof a === 'string' && a.includes('@morluto/rea'))) {
    return false;
  }
  const hasMcpArg = entry.args.includes('mcp') || entry.args.includes('--mcp');
  if (!hasMcpArg) return false;

  const firstArg = entry.args[0];
  if (
    typeof firstArg === 'string' &&
    (firstArg.endsWith('.mjs') || firstArg.endsWith('.js')) &&
    path.isAbsolute(firstArg)
  ) {
    return fs.existsSync(firstArg);
  }
  if (entry.args.some((a) => typeof a === 'string' && a.startsWith('rea-agents'))) {
    return true;
  }
  return false;
}

function printBanner() {
  console.log(`
  ██████╗ ███╗   ███╗███╗   ██╗██╗██████╗ ███████╗ █████╗ 
 ██╔═══██╗████╗ ████║████╗  ██║██║██╔══██╗██╔════╝██╔══██╗
 ██║   ██║██╔████╔██║██╔██╗ ██║██║██████╔╝█████╗  ███████║
 ██║   ██║██║╚██╔╝██║██║╚██╗██║██║██╔══██╗██╔══╝  ██╔══██║
 ╚██████╔╝██║ ╚═╝ ██║██║ ╚████║██║██║  ██║███████╗██║  ██║
  ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
  Two-Tier Autonomous Reverse Engineering Framework (v${VERSION})
`);
}

function printHelp() {
  const schemaCount = getBundledSchemaCount();
  printBanner();
  console.log(`Usage:
  omnirea setup [target]               Configure AI assistants safely (with backups & --dry-run)
  omnirea scan <file|dir>              Fast Tier-1 magic header, format, architecture & dir scan
  omnirea triage <file|dir|.asar>      Windowed extraction of endpoints, credentials & IPs
  omnirea verify <file>                11-signal static parity audit & optional VM differential fuzzing
  omnirea playbooks                    List all 16 integrated REAP domain playbooks
  omnirea doctor                       Check local toolchain environment & REA Node compatibility
  omnirea version                      Show current OmniREA version
  omnirea help                         Show this help message

Setup Targets:
  omnirea setup                        Auto-detect user-level AI clients (Antigravity, Claude Desktop, global Cursor)
  omnirea setup antigravity            Install skills, rules, ${schemaCount} schemas & register REA in ~/.gemini/config/mcp_config.json
  omnirea setup cursor                 Merge .cursor/mcp.json & deploy .cursorrules in current workspace
  omnirea setup claude                 Register Claude Desktop MCP & deploy CLAUDE.md in current workspace
  omnirea setup workspace              Configure current project workspace (.cursor, .cursorrules, CLAUDE.md, skills, playbooks)

Options:
  --deep, -d                           Enable deep static metadata, entropy, native tool probe & Tier-2 escalation plan
  --json                               Output machine-readable structured JSON
  --dry-run, -n                        Preview setup writes and backups without modifying disk
  --force, -f                          Overwrite existing custom rules or valid REA MCP entries (backs up first)
  --reference <file>                   Original reference JS file for live 200-vector VM differential testing in verify
  --func <name>                        Restrict verify differential fuzzing to a single function name
  --rea-version <ver>                  Pin explicit rea-agents version during setup (e.g. 6.7.0 or 7.0.0)
`);
}

// ---------- Safe Process Probing (Direct spawnSync, shell: false) ----------

function resolveBinaryOnPath(binName) {
  const locator = process.platform === 'win32' ? 'where.exe' : 'which';
  const res = spawnSync(locator, [binName], {
    shell: false,
    encoding: 'utf-8',
    timeout: 4000
  });
  if (res.status !== 0 || !res.stdout) return null;
  const candidates = res.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  if (candidates.length === 0) return null;
  if (process.platform === 'win32') {
    const exe = candidates.find((c) => c.toLowerCase().endsWith('.exe'));
    return exe || candidates[0];
  }
  return candidates[0];
}

function findVsDumpbinOnWindows() {
  if (process.platform !== 'win32') return null;
  const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const vswhere = path.join(pf86, 'Microsoft Visual Studio', 'Installer', 'vswhere.exe');
  if (!fs.existsSync(vswhere)) return null;
  const res = spawnSync(
    vswhere,
    ['-latest', '-products', '*', '-find', '**\\Hostx64\\x64\\dumpbin.exe'],
    { shell: false, encoding: 'utf-8', timeout: 5000 }
  );
  if (res.status !== 0 || !res.stdout) return null;
  const found = res.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l && fs.existsSync(l));
  return found || null;
}

function runToolSafe(executablePath, args, timeoutMs = 4000) {
  if (!executablePath) return { ok: false, status: -1, stdout: '', stderr: '' };
  const isWinBatch =
    process.platform === 'win32' && /\.(cmd|bat)$/i.test(executablePath);
  const cmd = isWinBatch ? process.env.ComSpec || 'C:\\Windows\\System32\\cmd.exe' : executablePath;
  const cmdArgs = isWinBatch ? ['/d', '/s', '/c', executablePath, ...args] : args;

  const res = spawnSync(cmd, cmdArgs, {
    shell: false,
    encoding: 'utf-8',
    timeout: timeoutMs,
    maxBuffer: 2 * 1024 * 1024
  });
  return {
    ok: !res.error && res.status === 0,
    status: res.status ?? -1,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    error: res.error ? res.error.message : null
  };
}

function probeExecutable(binName, args, fallbackResolver = null, acceptResult = null) {
  let resolved = binName === 'node' ? process.execPath : resolveBinaryOnPath(binName);
  let viaFallback = false;
  if (!resolved && typeof fallbackResolver === 'function') {
    resolved = fallbackResolver();
    viaFallback = Boolean(resolved);
  }
  if (!resolved) {
    return { installed: false, path: null, note: null };
  }
  const run = runToolSafe(resolved, args, 4000);
  const installed = typeof acceptResult === 'function' ? acceptResult(run) : run.ok;
  return {
    installed,
    path: resolved,
    viaFallback,
    note: viaFallback && installed ? 'Detected via Visual Studio BuildTools (not on default PATH)' : null
  };
}

// ---------- Format Detection, Entropy & ASAR Header Parser ----------

function computeShannonEntropy(buffer) {
  if (!buffer || buffer.length === 0) return 0;
  const sampleLen = Math.min(buffer.length, 2 * 1024 * 1024);
  const freq = new Uint32Array(256);
  for (let i = 0; i < sampleLen; i++) {
    freq[buffer[i]]++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] === 0) continue;
    const p = freq[i] / sampleLen;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

function readBytesAt(fd, length, position) {
  if (length <= 0) return Buffer.alloc(0);
  const buf = Buffer.alloc(length);
  let totalRead = 0;
  while (totalRead < length) {
    const n = fs.readSync(fd, buf, totalRead, length - totalRead, position + totalRead);
    if (n <= 0) break;
    totalRead += n;
  }
  return totalRead === length ? buf : buf.subarray(0, totalRead);
}

function readAsarHeaderFromFd(fd, fileSize, maxHeaderBytes = 32 * 1024 * 1024) {
  if (fileSize < 20) return null;
  const prefix = readBytesAt(fd, 16, 0);
  if (prefix.length < 16 || prefix.readUInt32LE(0) !== 4) return null;
  const headerPickleSize = prefix.readUInt32LE(4);
  const jsonLen = prefix.readUInt32LE(12);
  if (
    jsonLen < 10 ||
    jsonLen > maxHeaderBytes ||
    16 + jsonLen > fileSize ||
    headerPickleSize < jsonLen + 8
  ) {
    return null;
  }
  const fullHeader = readBytesAt(fd, 16 + jsonLen, 0);
  if (fullHeader.length < 16 + jsonLen) return null;
  return parseAsarHeader(fullHeader);
}

function detectFormatFromFd(fd, fileSize, filePath = '') {
  const headLen = Math.min(fileSize, 65536);
  const headBuf = readBytesAt(fd, headLen, 0);

  // Full ASAR header probe (handles real Electron app.asar headers > 64 KB)
  if (headBuf.length >= 16 && headBuf.readUInt32LE(0) === 4) {
    const asar = readAsarHeaderFromFd(fd, fileSize);
    if (asar) {
      return {
        format: 'ASAR',
        type: `Electron Application Archive (${asar.entryCount} files)`,
        tier2Recommended: false,
        metadata: {
          headerJsonBytes: asar.headerJsonBytes,
          dataOffset: asar.dataOffset,
          entryCount: asar.entryCount,
          sampleEntries: asar.entries.slice(0, 15).map((e) => e.path)
        }
      };
    }
  }

  // Handle PEs whose e_lfanew/section table extends past 64 KB
  if (headBuf.length >= 0x40 && headBuf[0] === 0x4d && headBuf[1] === 0x5a) {
    const peOffset = headBuf.readUInt32LE(0x3c);
    if (peOffset > 0 && peOffset + 4096 > headBuf.length && peOffset < 2 * 1024 * 1024 && peOffset < fileSize) {
      const peHead = readBytesAt(fd, Math.min(fileSize, peOffset + 4096), 0);
      return detectFormat(peHead, filePath);
    }
  }

  const det = detectFormat(headBuf, filePath);

  // Preserve JSON detection for files between 64 KB and 2 MB
  if (det.format === 'Binary/Data' && fileSize > headLen && fileSize <= 2 * 1024 * 1024) {
    const trimmed = headBuf.subarray(0, Math.min(headBuf.length, 1024)).toString('utf-8').trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        JSON.parse(readBytesAt(fd, fileSize, 0).toString('utf-8'));
        return { format: 'JSON', type: 'JSON Data / Manifest', tier2Recommended: false };
      } catch {
        // not valid JSON
      }
    }
  }

  return det;
}

function parseAsarHeader(buffer) {
  // Chromium Pickle header: [0..3]=4 (payload size), [4..7]=header pickle size,
  // [8..11]=header payload size, [12..15]=string length, [16..16+strLen]=UTF-8 JSON
  if (!buffer || buffer.length < 20) return null;
  if (buffer.readUInt32LE(0) !== 4) return null;
  const jsonLen = buffer.readUInt32LE(12);
  if (jsonLen < 10 || jsonLen > 32 * 1024 * 1024 || 16 + jsonLen > buffer.length) {
    return null;
  }
  const headerSlice = buffer.subarray(16, 16 + jsonLen).toString('utf-8');
  if (!headerSlice.startsWith('{') || !headerSlice.includes('"files"')) return null;
  try {
    const parsed = JSON.parse(headerSlice);
    if (!parsed || typeof parsed.files !== 'object') return null;
    const dataOffset = 8 + buffer.readUInt32LE(4);
    const entries = [];
    const walk = (node, prefix) => {
      if (!node || typeof node !== 'object') return;
      for (const [name, meta] of Object.entries(node)) {
        const rel = prefix ? `${prefix}/${name}` : name;
        if (meta && meta.files) {
          walk(meta.files, rel);
        } else if (meta && typeof meta.size === 'number') {
          entries.push({
            path: rel,
            size: meta.size,
            offset: meta.offset !== undefined ? dataOffset + Number(meta.offset) : null
          });
        }
      }
    };
    walk(parsed.files, '');
    return { headerJsonBytes: jsonLen, dataOffset, entryCount: entries.length, entries };
  } catch {
    return null;
  }
}

function parsePeMetadata(buffer) {
  if (buffer.length < 0x40 || buffer[0] !== 0x4d || buffer[1] !== 0x5a) return null;
  const peOffset = buffer.readUInt32LE(0x3c);
  if (peOffset + 24 > buffer.length) return null;
  if (
    buffer[peOffset] !== 0x50 ||
    buffer[peOffset + 1] !== 0x45 ||
    buffer[peOffset + 2] !== 0x00 ||
    buffer[peOffset + 3] !== 0x00
  ) {
    return { validPe: false };
  }
  const machine = buffer.readUInt16LE(peOffset + 4);
  const numSections = buffer.readUInt16LE(peOffset + 6);
  const optHeaderSize = buffer.readUInt16LE(peOffset + 20);
  const machineMap = {
    0x8664: 'x86_64 (AMD64)',
    0x014c: 'x86 (i386)',
    0xaa64: 'ARM64 (AArch64)',
    0x01c0: 'ARM'
  };
  const arch = machineMap[machine] || `0x${machine.toString(16)}`;
  const sectionTableOffset = peOffset + 24 + optHeaderSize;
  const sections = [];
  for (let i = 0; i < Math.min(numSections, 32); i++) {
    const off = sectionTableOffset + i * 40;
    if (off + 40 > buffer.length) break;
    const name = buffer
      .subarray(off, off + 8)
      .toString('ascii')
      .replace(/\0+$/, '');
    const virtualSize = buffer.readUInt32LE(off + 8);
    const rawSize = buffer.readUInt32LE(off + 16);
    sections.push({ name, virtualSize, rawSize });
  }
  const packerHints = sections
    .map((s) => s.name)
    .filter((n) => /^(UPX\d|\.vmp|themida|\.aspack|\.petite)/i.test(n));
  return { validPe: true, architecture: arch, sectionCount: numSections, sections, packerHints };
}

function parseElfMetadata(buffer) {
  if (buffer.length < 20) return null;
  const is64 = buffer[4] === 2;
  const isLE = buffer[5] === 1;
  const machine = isLE ? buffer.readUInt16LE(18) : buffer.readUInt16BE(18);
  const archMap = {
    0x3e: 'x86_64',
    0xb7: 'ARM64 (AArch64)',
    0x03: 'x86',
    0x28: 'ARM',
    0xf3: 'RISC-V',
    0x08: 'MIPS'
  };
  return {
    bits: is64 ? 64 : 32,
    endianness: isLE ? 'little-endian' : 'big-endian',
    architecture: archMap[machine] || `0x${machine.toString(16)}`
  };
}

function detectFormat(buffer, filePath = '') {
  if (!buffer || buffer.length < 4) {
    return { format: 'unknown', type: 'File too small', tier2Recommended: false };
  }

  if (buffer[0] === 0x4d && buffer[1] === 0x5a) {
    const pe = parsePeMetadata(buffer);
    const archLabel = pe && pe.validPe ? ` (${pe.architecture})` : '';
    return {
      format: 'PE/COFF',
      type: `Windows Executable/DLL${archLabel}`,
      tier2Recommended: true,
      metadata: pe
    };
  }
  if (buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46) {
    const elf = parseElfMetadata(buffer);
    return {
      format: 'ELF',
      type: `Linux/Android Binary (${elf ? `${elf.bits}-bit ${elf.architecture}` : 'ELF'})`,
      tier2Recommended: true,
      metadata: elf
    };
  }
  if (buffer[0] === 0xca && buffer[1] === 0xfe && buffer[2] === 0xba && buffer[3] === 0xbe) {
    // Distinguish Mach-O Universal Fat (nfat_arch < 32) from Java .class (major version >= 45)
    const secondWord = buffer.length >= 8 ? buffer.readUInt32BE(4) : 0;
    if (secondWord > 0 && secondWord < 32) {
      return {
        format: 'Mach-O',
        type: `Apple Universal Fat Binary (${secondWord} architectures)`,
        tier2Recommended: true
      };
    }
    return {
      format: 'Java Class',
      type: 'JVM Compiled Bytecode (.class)',
      tier2Recommended: true
    };
  }
  if (
    (buffer[0] === 0xfe && buffer[1] === 0xed && buffer[2] === 0xfa && (buffer[3] === 0xce || buffer[3] === 0xcf)) ||
    ((buffer[0] === 0xce || buffer[0] === 0xcf) && buffer[1] === 0xfa && buffer[2] === 0xed && buffer[3] === 0xfe)
  ) {
    const is64 = buffer[0] === 0xcf || buffer[3] === 0xcf;
    return {
      format: 'Mach-O',
      type: `Apple Darwin / macOS / iOS Binary (${is64 ? '64-bit' : '32-bit'})`,
      tier2Recommended: true
    };
  }
  if (buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04) {
    const probeText = buffer.subarray(0, Math.min(buffer.length, 4096)).toString('latin1');
    if (probeText.includes('AndroidManifest.xml') || filePath.toLowerCase().endsWith('.apk')) {
      return { format: 'APK', type: 'Android Application Package (ZIP)', tier2Recommended: true };
    }
    if (probeText.includes('Payload/') || filePath.toLowerCase().endsWith('.ipa')) {
      return { format: 'IPA', type: 'iOS Application Archive (ZIP)', tier2Recommended: true };
    }
    return { format: 'ZIP', type: 'Archive (ZIP / JAR / Office / Package)', tier2Recommended: false };
  }
  if (buffer[0] === 0x00 && buffer[1] === 0x61 && buffer[2] === 0x73 && buffer[3] === 0x6d) {
    return { format: 'WASM', type: 'WebAssembly Binary Module', tier2Recommended: true };
  }
  if (buffer.length >= 15 && buffer.subarray(0, 15).toString('utf-8') === 'SQLite format 3') {
    return { format: 'SQLite', type: 'SQLite 3 Database', tier2Recommended: false };
  }

  const asar = parseAsarHeader(buffer);
  if (asar) {
    return {
      format: 'ASAR',
      type: `Electron Application Archive (${asar.entryCount} files)`,
      tier2Recommended: false,
      metadata: {
        headerJsonBytes: asar.headerJsonBytes,
        dataOffset: asar.dataOffset,
        entryCount: asar.entryCount,
        sampleEntries: asar.entries.slice(0, 15).map((e) => e.path)
      }
    };
  }

  const textSample = buffer.subarray(0, Math.min(buffer.length, 1024)).toString('utf-8');
  if (textSample.includes('<!DOCTYPE html') || textSample.includes('<html')) {
    return { format: 'HTML', type: 'Web Page / Markup', tier2Recommended: false };
  }
  if (textSample.trim().startsWith('{') || textSample.trim().startsWith('[')) {
    try {
      if (buffer.length <= 2 * 1024 * 1024) {
        JSON.parse(buffer.toString('utf-8'));
        return { format: 'JSON', type: 'JSON Data / Manifest', tier2Recommended: false };
      }
    } catch {
      // fall through
    }
  }
  const ext = path.extname(filePath).toLowerCase();
  if (['.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx'].includes(ext)) {
    return { format: 'JavaScript', type: 'JavaScript / TypeScript Source or Bundle', tier2Recommended: false };
  }
  if (['.py', '.c', '.cc', '.cpp', '.h', '.rs', '.go', '.java', '.md', '.txt'].includes(ext)) {
    return { format: 'Source/Text', type: `Text / Source (${ext})`, tier2Recommended: false };
  }

  return { format: 'Binary/Data', type: 'Generic binary or raw data', tier2Recommended: false };
}

function getEscalationPlan(format) {
  const plans = {
    'PE/COFF': {
      playbook: 'playbooks/03_native_binary_exploration.md',
      tier1Commands: ['omnirea triage <file>', 'dumpbin /headers /dependents /imports <file>'],
      tier2McpTools: ['open_binary', 'inspect_pe_resources', 'binary_overview', 'analyze_function', 'procedure_pseudo_code']
    },
    ELF: {
      playbook: 'playbooks/03_native_binary_exploration.md',
      tier1Commands: ['readelf -h -d -s <file>', 'objdump -d <file>'],
      tier2McpTools: ['open_binary', 'inspect_binary_layout', 'binary_overview', 'analyze_function']
    },
    'Mach-O': {
      playbook: 'playbooks/03_native_binary_exploration.md',
      tier1Commands: ['otool -hv -L <file>', 'nm -u <file>'],
      tier2McpTools: ['open_binary', 'inspect_macho', 'inspect_signature', 'analyze_function']
    },
    WASM: {
      playbook: 'playbooks/06_wasm_portability.md',
      tier1Commands: ['wasm-objdump -x <file>', 'omnirea triage <file>'],
      tier2McpTools: ['inspect_wasm_artifact', 'compare_wasm_interfaces']
    },
    ASAR: {
      playbook: 'playbooks/11_electron_and_javascript.md',
      tier1Commands: ['omnirea triage <file>', 'npx @electron/asar list <file>'],
      tier2McpTools: ['analyze_javascript_application', 'inspect_electron_fuses', 'trace_javascript_semantics']
    },
    JavaScript: {
      playbook: 'playbooks/11_electron_and_javascript.md',
      tier1Commands: ['omnirea triage <file>', 'rg -uu "https?://|ipcMain|contextBridge" <dir>'],
      tier2McpTools: ['analyze_javascript_application', 'trace_javascript_semantics', 'recover_javascript_sources']
    },
    APK: {
      playbook: 'playbooks/08_android_and_mobile.md',
      tier1Commands: ['apktool d -s -r <file>', 'omnirea triage <extracted_dir>'],
      tier2McpTools: ['inspect_android_package', 'search_android_classes', 'decode_android_resources']
    }
  };
  return (
    plans[format] || {
      playbook: 'playbooks/01_getting_started.md',
      tier1Commands: ['omnirea triage <file>'],
      tier2McpTools: ['open_binary', 'inspect_artifact']
    }
  );
}

function collectFilesRecursive(dirPath, maxFiles = 1000) {
  const results = [];
  const skipDirs = new Set(['.git', 'node_modules']);
  const stack = [dirPath];
  while (stack.length > 0 && results.length < maxFiles) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) {
          stack.push(full);
        }
      } else if (entry.isFile()) {
        results.push(full);
        if (results.length >= maxFiles) break;
      }
    }
  }
  return results;
}

// ---------- Command: scan ----------

function scanFile(filePath, opts = {}) {
  if (!fs.existsSync(filePath)) {
    console.error(`Error: File or directory "${filePath}" not found.`);
    process.exit(1);
  }

  const stat = fs.statSync(filePath);
  if (stat.isDirectory()) {
    const files = collectFilesRecursive(filePath, 1000);
    const formatCounts = {};
    let totalBytes = 0;
    const tier2Candidates = [];
    const scannedFiles = [];
    const skippedFiles = [];

    for (const f of files) {
      const rel = path.relative(filePath, f);
      let fStat;
      try {
        fStat = fs.statSync(f);
      } catch (err) {
        skippedFiles.push({ file: rel, reason: err.code || err.message });
        continue;
      }
      let det;
      let fd = null;
      try {
        fd = fs.openSync(f, 'r');
        det = detectFormatFromFd(fd, fStat.size, f);
      } catch (err) {
        skippedFiles.push({ file: rel, reason: err.code || err.message });
        continue;
      } finally {
        if (fd !== null) {
          try {
            fs.closeSync(fd);
          } catch {
            // ignore close error
          }
        }
      }
      totalBytes += fStat.size;
      formatCounts[det.format] = (formatCounts[det.format] || 0) + 1;
      if (det.tier2Recommended) {
        tier2Candidates.push({ file: rel, format: det.format, type: det.type, sizeBytes: fStat.size });
      }
      if (scannedFiles.length < 50) {
        scannedFiles.push({ file: rel, format: det.format, sizeBytes: fStat.size });
      }
    }

    const dirReport = {
      target: path.resolve(filePath),
      kind: 'directory',
      fileCount: files.length - skippedFiles.length,
      skippedCount: skippedFiles.length,
      ...(skippedFiles.length > 0 ? { skippedFiles: skippedFiles.slice(0, 50) } : {}),
      totalBytes,
      totalHuman: `${(totalBytes / 1024).toFixed(2)} KB`,
      formatBreakdown: formatCounts,
      tier2Recommended: tier2Candidates.length > 0,
      tier2Candidates: tier2Candidates.slice(0, 25),
      sampleFiles: scannedFiles
    };

    if (opts.deep) {
      dirReport.deep = {
        recommendedPlaybook:
          formatCounts['ASAR'] || formatCounts['JavaScript']
            ? 'playbooks/11_electron_and_javascript.md'
            : tier2Candidates.length > 0
              ? 'playbooks/03_native_binary_exploration.md'
              : 'playbooks/01_getting_started.md',
        nextCommand: `omnirea triage "${filePath}" --json`
      };
    }

    if (opts.json) {
      console.log(JSON.stringify(dirReport, null, 2));
      return;
    }

    printBanner();
    console.log(`Directory:   ${dirReport.target}`);
    console.log(`Files:       ${dirReport.fileCount} (${dirReport.totalHuman})${skippedFiles.length > 0 ? ` [${skippedFiles.length} unreadable skipped]` : ''}`);
    console.log(`Formats:     ${Object.entries(formatCounts).map(([k, v]) => `${k}=${v}`).join(', ') || 'none'}`);
    console.log(`Tier-2 Rec:  ${dirReport.tier2Recommended ? `YES (${tier2Candidates.length} native/compiled target(s))` : 'NO [Stay in Tier-1 Fast Path]'}`);
    if (tier2Candidates.length > 0) {
      console.log(`\nTier-2 Candidates:`);
      tier2Candidates.slice(0, 10).forEach((c) => {
        console.log(`  - ${c.file} [${c.format}: ${c.type}]`);
      });
    }
    if (opts.deep && dirReport.deep) {
      console.log(`\nDeep Escalation Plan:`);
      console.log(`  Playbook:  ${dirReport.deep.recommendedPlaybook}`);
      console.log(`  Next Step: ${dirReport.deep.nextCommand}`);
    }
    console.log('');
    return;
  }

  // Stream single file in 4 MB chunks (constant memory, supports >2 GiB files)
  const sha256Hash = crypto.createHash('sha256');
  const md5Hash = crypto.createHash('md5');
  const ENTROPY_CAP = 2 * 1024 * 1024;
  const STREAM_CHUNK = 4 * 1024 * 1024;
  let detection;
  let entropySample = Buffer.alloc(0);

  let fd = null;
  try {
    fd = fs.openSync(filePath, 'r');
    detection = detectFormatFromFd(fd, stat.size, filePath);

    const chunkBuf = Buffer.alloc(Math.min(STREAM_CHUNK, Math.max(stat.size, 1)));
    const entropyChunks = [];
    let entropyCollected = 0;
    let pos = 0;

    while (pos < stat.size) {
      const toRead = Math.min(chunkBuf.length, stat.size - pos);
      const n = fs.readSync(fd, chunkBuf, 0, toRead, pos);
      if (n <= 0) break;
      const slice = chunkBuf.subarray(0, n);
      sha256Hash.update(slice);
      md5Hash.update(slice);
      if (opts.deep && entropyCollected < ENTROPY_CAP) {
        const take = Math.min(n, ENTROPY_CAP - entropyCollected);
        entropyChunks.push(Buffer.from(slice.subarray(0, take)));
        entropyCollected += take;
      }
      pos += n;
    }

    if (opts.deep && entropyChunks.length > 0) {
      entropySample = entropyChunks.length === 1 ? entropyChunks[0] : Buffer.concat(entropyChunks);
    }
  } catch (err) {
    console.error(`Error: Cannot read "${filePath}" (${err.code || err.message}).`);
    process.exit(1);
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }

  const hash = sha256Hash.digest('hex');
  const md5 = md5Hash.digest('hex');

  const report = {
    target: path.resolve(filePath),
    kind: 'file',
    sizeBytes: stat.size,
    sizeHuman: `${(stat.size / 1024).toFixed(2)} KB`,
    hashes: { sha256: hash, md5 },
    format: detection.format,
    type: detection.type,
    tier1Action: 'Fast CLI inspection (omnirea triage, strings, headers, symbols)',
    tier2Recommended: Boolean(detection.tier2Recommended),
    escalationTrigger: detection.tier2Recommended
      ? 'Target contains compiled bytecode/native logic. Escalate to Tier-2 for Ghidra/IDA decompilation & ReAgent parity verification.'
      : 'Target can be triaged in Tier-1 Fast Path with zero upfront MCP schema overhead.'
  };

  if (detection.metadata) {
    report.metadata = detection.metadata;
  }

  if (opts.deep) {
    const entropy = computeShannonEntropy(entropySample);
    const plan = getEscalationPlan(detection.format);
    let nativeProbe = null;

    if (detection.format === 'PE/COFF' && process.platform === 'win32') {
      const dumpbin = probeExecutable(
        'dumpbin',
        ['/?'],
        findVsDumpbinOnWindows,
        (r) => !r.error && (r.ok || /COFF\/PE Dumper/i.test(r.stdout + r.stderr))
      );
      if (dumpbin.installed && dumpbin.path) {
        const depRun = runToolSafe(dumpbin.path, ['/dependents', report.target], 4000);
        if (depRun.ok) {
          const dlls = [...new Set(depRun.stdout.match(/[A-Za-z0-9_.-]+\.dll/gi) || [])];
          nativeProbe = { tool: 'dumpbin /dependents', importedDlls: dlls.slice(0, 25) };
        }
      }
    } else if (detection.format === 'ELF' && process.platform !== 'win32') {
      const readelf = probeExecutable('readelf', ['--version']);
      if (readelf.installed && readelf.path) {
        const hdrRun = runToolSafe(readelf.path, ['-h', report.target], 4000);
        if (hdrRun.ok) {
          nativeProbe = { tool: 'readelf -h', summary: hdrRun.stdout.split(/\r?\n/).slice(0, 12) };
        }
      }
    }

    report.deep = {
      shannonEntropy: entropy,
      packingSuspected:
        entropy > 7.2 || Boolean(detection.metadata?.packerHints?.length),
      playbook: plan.playbook,
      tier1Commands: plan.tier1Commands,
      tier2McpTools: plan.tier2McpTools,
      nativeProbe
    };
  }

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  printBanner();
  console.log(`Target:      ${report.target}`);
  console.log(`Size:        ${report.sizeHuman} (${report.sizeBytes} bytes)`);
  console.log(`Format:      ${report.format} (${report.type})`);
  console.log(`SHA-256:     ${report.hashes.sha256}`);
  console.log(`MD5:         ${report.hashes.md5}`);
  if (detection.metadata?.sections?.length) {
    console.log(
      `Sections:    ${detection.metadata.sections.map((s) => s.name).join(', ')}`
    );
  }
  console.log(`\nRouting Recommendation:`);
  console.log(`  Tier-1 Recon:  ${report.tier1Action}`);
  console.log(`  Tier-2 Needed: ${report.tier2Recommended ? 'YES [Escalate to REA MCP / ReAgent]' : 'NO [Stay in Tier-1 Fast Path]'}`);
  console.log(`  Rationale:     ${report.escalationTrigger}`);

  if (opts.deep && report.deep) {
    console.log(`\nDeep Static Analysis (--deep):`);
    console.log(`  Entropy:       ${report.deep.shannonEntropy} bits/byte (${report.deep.packingSuspected ? 'HIGH - packing/compression likely' : 'normal'})`);
    console.log(`  Playbook:      ${report.deep.playbook}`);
    console.log(`  Tier-2 Tools:  ${report.deep.tier2McpTools.join(' -> ')}`);
    if (report.deep.nativeProbe?.importedDlls) {
      console.log(`  Linked DLLs:   ${report.deep.nativeProbe.importedDlls.join(', ')}`);
    }
  }
  console.log('');
}

// ---------- Command: triage (True Chunked Windowed Regex + ASAR + Dir) ----------

function sanitizeWindow(str) {
  return str.replace(/[\r\n\t]+/g, ' ').replace(/[^\x20-\x7e]/g, '.').trim();
}

function scanChunkWindowed(text, fileLabel, baseOffset, collectors) {
  const WINDOW = 60;
  const patterns = [
    {
      bucket: 'urls',
      regex: /(?:https?|wss?):\/\/[a-zA-Z0-9_\-.]+(?::\d+)?(?:\/[a-zA-Z0-9_.\-~%!$&'()*+,;=:@/]*)?/gi
    },
    {
      bucket: 'potentialCredentials',
      regex:
        /(?:['"]?(?:api[_-]?key|secret[_-]?key|auth[_-]?token|bearer[_-]?token|access[_-]?token|private[_-]?key|password|secret|token|jwt)['"]?[\w\s]{0,20}[:=]\s*['"`]([a-zA-Z0-9_\-.!@#$%^&*+/=]{8,128})['"`]|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?|AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{16,}|AIzaSy[A-Za-z0-9_-]{20,})/gi
    },
    {
      bucket: 'ipAddresses',
      regex: /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g
    }
  ];

  for (const { bucket, regex } of patterns) {
    let m;
    while ((m = regex.exec(text)) !== null) {
      const val = m[0];
      const absOffset = baseOffset + m.index;
      const dedupeKey = `${fileLabel}:${val}`;
      if (collectors[bucket].seen.has(dedupeKey)) continue;
      collectors[bucket].seen.add(dedupeKey);

      const winStart = Math.max(0, m.index - WINDOW);
      const winEnd = Math.min(text.length, m.index + val.length + WINDOW);
      collectors[bucket].items.push({
        value: val,
        file: fileLabel,
        offset: absOffset,
        context: sanitizeWindow(text.slice(winStart, winEnd))
      });
    }
  }
}

function triageSingleFileChunked(absPath, label, collectors, maxBytes = 64 * 1024 * 1024) {
  const stat = fs.statSync(absPath);
  const CHUNK_SIZE = 4 * 1024 * 1024;
  const OVERLAP = 512;
  const bytesToScan = Math.min(stat.size, maxBytes);
  const truncated = stat.size > maxBytes;
  let asarInfo = null;

  const fd = fs.openSync(absPath, 'r');
  try {
    // Check if Electron ASAR archive (handles headers larger than 64 KB)
    const asarProbe = readAsarHeaderFromFd(fd, stat.size);
    if (asarProbe) {
      asarInfo = {
        headerJsonBytes: asarProbe.headerJsonBytes,
        entryCount: asarProbe.entryCount,
        sampleEntries: asarProbe.entries.slice(0, 20).map((e) => e.path)
      };
    }

    let pos = 0;
    const readBuf = Buffer.alloc(Math.min(CHUNK_SIZE, Math.max(bytesToScan, 1)));
    while (pos < bytesToScan) {
      const len = Math.min(readBuf.length, bytesToScan - pos);
      const bytesRead = fs.readSync(fd, readBuf, 0, len, pos);
      if (bytesRead <= 0) break;
      const chunkText = readBuf.subarray(0, bytesRead).toString('latin1');
      scanChunkWindowed(chunkText, label, pos, collectors);
      if (pos + bytesRead >= bytesToScan) break;
      pos += bytesRead - OVERLAP;
    }
  } finally {
    fs.closeSync(fd);
  }
  return { bytesScanned: bytesToScan, truncated, asarInfo };
}

function triageFile(targetPath, opts = {}) {
  if (!fs.existsSync(targetPath)) {
    console.error(`Error: File or directory "${targetPath}" not found.`);
    process.exit(1);
  }

  const stat = fs.statSync(targetPath);
  const collectors = {
    urls: { seen: new Set(), items: [] },
    potentialCredentials: { seen: new Set(), items: [] },
    ipAddresses: { seen: new Set(), items: [] }
  };

  let filesScanned = 0;
  let totalBytesScanned = 0;
  let anyTruncated = false;
  let asarManifest = null;
  const skippedFiles = [];

  if (stat.isDirectory()) {
    const files = collectFilesRecursive(targetPath, 500);
    for (const f of files) {
      const rel = path.relative(targetPath, f);
      try {
        const res = triageSingleFileChunked(f, rel, collectors);
        filesScanned++;
        totalBytesScanned += res.bytesScanned;
        if (res.truncated) anyTruncated = true;
      } catch (err) {
        skippedFiles.push({ file: rel, reason: err.code || err.message });
      }
    }
  } else {
    try {
      const res = triageSingleFileChunked(targetPath, path.basename(targetPath), collectors);
      filesScanned = 1;
      totalBytesScanned = res.bytesScanned;
      anyTruncated = res.truncated;
      asarManifest = res.asarInfo;
    } catch (err) {
      console.error(`Error: Cannot read "${targetPath}" (${err.code || err.message}).`);
      process.exit(1);
    }
  }

  const urlLimit = opts.deep ? 50 : 20;
  const credLimit = opts.deep ? 40 : 15;
  const ipLimit = opts.deep ? 30 : 10;

  const results = {
    target: path.resolve(targetPath),
    filesScanned,
    skippedCount: skippedFiles.length,
    ...(skippedFiles.length > 0 ? { skippedFiles: skippedFiles.slice(0, 50) } : {}),
    bytesScanned: totalBytesScanned,
    windowChars: 60,
    truncated: anyTruncated,
    ...(asarManifest ? { asar: asarManifest } : {}),
    totals: {
      urls: collectors.urls.items.length,
      potentialCredentials: collectors.potentialCredentials.items.length,
      ipAddresses: collectors.ipAddresses.items.length
    },
    findings: {
      urls: collectors.urls.items.slice(0, urlLimit),
      potentialCredentials: collectors.potentialCredentials.items.slice(0, credLimit),
      ipAddresses: collectors.ipAddresses.items.slice(0, ipLimit)
    }
  };

  if (opts.json) {
    console.log(JSON.stringify(results, null, 2));
    return;
  }

  printBanner();
  console.log(`Windowed Triage Results for: ${targetPath}`);
  console.log(`Scanned: ${filesScanned} file(s), ${totalBytesScanned.toLocaleString()} bytes (±60 char windows)\n`);
  if (asarManifest) {
    console.log(`[+] ASAR Archive Manifest: ${asarManifest.entryCount} packaged files`);
  }

  console.log(`[+] Discovered URLs / Endpoints (${results.totals.urls}):`);
  results.findings.urls.forEach((u) =>
    console.log(`    - [${u.file}@${u.offset}] ${u.value}\n      ctx: ${u.context}`)
  );

  console.log(`\n[+] Potential Secrets & Tokens (${results.totals.potentialCredentials}):`);
  results.findings.potentialCredentials.forEach((k) =>
    console.log(`    - [${k.file}@${k.offset}] ${k.value}\n      ctx: ${k.context}`)
  );

  console.log(`\n[+] Discovered IPv4 Addresses (${results.totals.ipAddresses}):`);
  results.findings.ipAddresses.forEach((ip) =>
    console.log(`    - [${ip.file}@${ip.offset}] ${ip.value}\n      ctx: ${ip.context}`)
  );
  console.log('');
}

// ---------- Command: verify (Honest 11-Signal Static Parity + Live VM Differential Fuzzing) ----------

function stripComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:\\])\/\/[^\n]*/g, '$1');
}

function extractFunctionsFromSource(source) {
  const funcs = [];
  const patterns = [
    /(?:export\s+)?(?:async\s+)?function\s+([a-zA-Z0-9_$]+)\s*\(([^)]*)\)\s*\{/g,
    /(?:export\s+)?(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*\{/g
  ];
  const seenOffsets = new Set();

  for (const headerRegex of patterns) {
    let match;
    while ((match = headerRegex.exec(source)) !== null) {
      if (seenOffsets.has(match.index)) continue;
      seenOffsets.add(match.index);
      const name = match[1];
      const params = match[2]
        .split(',')
        .map((p) => p.trim())
        .filter(Boolean);
      const bodyStart = match.index + match[0].length;
      let depth = 1;
      let i = bodyStart;
      let inStr = null;
      let escaped = false;
      while (depth > 0 && i < source.length) {
        const ch = source[i];
        if (inStr) {
          if (escaped) {
            escaped = false;
          } else if (ch === '\\') {
            escaped = true;
          } else if (ch === inStr) {
            inStr = null;
          }
        } else if (ch === '"' || ch === "'" || ch === '`') {
          inStr = ch;
        } else if (ch === '{') {
          depth++;
        } else if (ch === '}') {
          depth--;
        }
        i++;
      }
      const rawBody = source.slice(bodyStart, Math.max(bodyStart, i - 1));
      const cleanBody = stripComments(rawBody);
      const nonEmptyLines = cleanBody
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const branches = (cleanBody.match(/\b(?:if|else\s+if|for|while|switch|case|catch)\b|\?|&&|\|\|/g) || []).length;
      const loops = (cleanBody.match(/\b(?:for|while|do)\b/g) || []).length;
      const callees = [
        ...new Set(
          (cleanBody.match(/\b([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(/g) || [])
            .map((s) => s.replace(/\s*\($/, ''))
            .filter((n) => !['if', 'for', 'while', 'switch', 'catch', 'return', 'typeof', 'function'].includes(n))
        )
      ];
      const constants = [
        ...new Set(cleanBody.match(/\b(?:0x[0-9a-fA-F]+|\d{2,})\b/g) || [])
      ];
      const bitwiseOps = [
        ...new Set(cleanBody.match(/(?:>>>|>>|<<|(?<!&)&(?!&)|(?<!\|)\|(?!\|)|\^|%)/g) || [])
      ];

      funcs.push({
        name,
        params,
        rawBody,
        cleanBody,
        lineCount: nonEmptyLines.length,
        statementCount: nonEmptyLines.length,
        cyclomaticComplexity: branches + 1,
        loopCount: loops,
        callees,
        constants,
        bitwiseOps
      });
    }
  }
  return funcs;
}

const DIFF_WORKER_SOURCE = `
'use strict';
const fs = require('node:fs');
const vm = require('node:vm');

function encodeVectorsJson(vectors) {
  return JSON.stringify(
    vectors.map((vec) => vec.map((item) => (item === undefined ? '__OMNIREA_UNDEF__' : item)))
  );
}

function decodeCanonicalForDisplay(serialized) {
  if (typeof serialized !== 'string') return serialized;
  try {
    const parsed = JSON.parse(serialized);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && typeof parsed.$t === 'string') {
      if (parsed.$t === 'undefined') return 'undefined';
      if (parsed.$t === 'null') return null;
      if (parsed.$t === 'number') return parsed.v;
      if (parsed.$t === 'bigint') return parsed.v + 'n';
      if (parsed.$t === 'symbol') return parsed.v;
      if (parsed.$t === 'promise') return 'Promise<' + JSON.stringify(decodeCanonicalForDisplay(parsed.v)) + '>';
      if (parsed.$t === 'promise_rejected') return 'Promise.reject(' + parsed.err + ')';
      if (parsed.$t === 'date') return 'Date(' + parsed.v + ')';
      if (parsed.$t === 'regexp') return '/' + parsed.s + '/' + parsed.f;
      if (parsed.$t === 'error') return parsed.name + ': ' + parsed.msg;
      return parsed;
    }
    return parsed;
  } catch {
    return serialized;
  }
}

function initIsolatedModuleVm(userCode) {
  const ctx = vm.createContext(Object.create(null), {
    codeGeneration: { strings: false, wasm: false },
    microtaskMode: 'afterEvaluate'
  });
  const harness = [
    'var module = { exports: {} };',
    'var exports = module.exports;',
    'var globalThis = this;',
    'var self = this;',
    'function fetch(url, init) {',
    '  return {',
    '    __stubFetch: true,',
    '    url: String(url),',
    '    method: (init && init.method) || "GET",',
    '    headers: (init && init.headers) || {},',
    '    body: (init && init.body !== undefined) ? init.body : null',
    '  };',
    '}',
    'var console = { log: function(){}, warn: function(){}, error: function(){} };',
    'function __omnireaSerialize(val) {',
    '  var ancestors = [];',
    '  var MAX_DEPTH = 32;',
    '  function ser(v, depth) {',
    '    if (depth > MAX_DEPTH) return JSON.stringify({ $t: "max_depth" });',
    '    if (v === undefined) return JSON.stringify({ $t: "undefined" });',
    '    if (v === null) return JSON.stringify({ $t: "null" });',
    '    var t = typeof v;',
    '    if (t === "boolean") return v ? "true" : "false";',
    '    if (t === "string") return JSON.stringify(v);',
    '    if (t === "number") {',
    '      if (Number.isNaN(v)) return JSON.stringify({ $t: "number", v: "NaN" });',
    '      if (v === Infinity) return JSON.stringify({ $t: "number", v: "Infinity" });',
    '      if (v === -Infinity) return JSON.stringify({ $t: "number", v: "-Infinity" });',
    '      if (Object.is(v, -0)) return JSON.stringify({ $t: "number", v: "-0" });',
    '      return JSON.stringify(v);',
    '    }',
    '    if (t === "bigint") return JSON.stringify({ $t: "bigint", v: v.toString() });',
    '    if (t === "symbol") return JSON.stringify({ $t: "symbol", v: String(v) });',
    '    if (t === "function") return JSON.stringify({ $t: "function", name: v.name || "", length: v.length });',
    '    var cycIdx = ancestors.indexOf(v);',
    '    if (cycIdx !== -1) return JSON.stringify({ $t: "cycle", at: cycIdx });',
    '    ancestors.push(v);',
    '    try {',
    '      if (v instanceof Date) {',
    '        var ms = v.getTime();',
    '        return JSON.stringify({ $t: "date", v: Number.isNaN(ms) ? "Invalid Date" : v.toISOString() });',
    '      }',
    '      if (v instanceof RegExp) {',
    '        return JSON.stringify({ $t: "regexp", s: v.source, f: v.flags });',
    '      }',
    '      if (ArrayBuffer.isView(v)) {',
    '        var bytes = new Uint8Array(v.buffer, v.byteOffset, v.byteLength);',
    '        var bArr = [];',
    '        for (var bi = 0; bi < Math.min(bytes.length, 1024); bi++) bArr.push(bytes[bi]);',
    '        var cName = (v.constructor && v.constructor.name) ? String(v.constructor.name) : "TypedArray";',
    '        return JSON.stringify({ $t: "typedarray", ctor: cName, len: bytes.length, b: bArr });',
    '      }',
    '      if (v instanceof Map) {',
    '        var mParts = [];',
    '        v.forEach(function(mv, mk) { mParts.push([ser(mk, depth + 1), ser(mv, depth + 1)]); });',
    '        return JSON.stringify({ $t: "map", e: mParts });',
    '      }',
    '      if (v instanceof Set) {',
    '        var sParts = [];',
    '        v.forEach(function(sv) { sParts.push(ser(sv, depth + 1)); });',
    '        return JSON.stringify({ $t: "set", v: sParts });',
    '      }',
    '      if (v instanceof Error) {',
    '        return JSON.stringify({ $t: "error", name: String(v.name), msg: String(v.message) });',
    '      }',
    '      if (Array.isArray(v)) {',
    '        var aParts = [];',
    '        for (var ai = 0; ai < v.length; ai++) {',
    '          aParts.push((ai in v) ? ser(v[ai], depth + 1) : JSON.stringify({ $t: "hole" }));',
    '        }',
    '        return "[" + aParts.join(",") + "]";',
    '      }',
    '      var keys = Object.keys(v);',
    '      var oParts = [];',
    '      for (var ki = 0; ki < keys.length; ki++) {',
    '        var k = keys[ki];',
    '        var pv;',
    '        try {',
    '          pv = v[k];',
    '        } catch (ge) {',
    '          oParts.push(JSON.stringify(k) + ":" + JSON.stringify({ $t: "getter_error", err: ge && ge.name ? String(ge.name) : String(ge) }));',
    '          continue;',
    '        }',
    '        oParts.push(JSON.stringify(k) + ":" + ser(pv, depth + 1));',
    '      }',
    '      return "{" + oParts.join(",") + "}";',
    '    } finally {',
    '      ancestors.pop();',
    '    }',
    '  }',
    '  return ser(val, 0);',
    '}'
  ].join('\\n');

  const collectMeta = [
    '(function() {',
    '  var collected = Object.create(null);',
    '  function addFrom(obj) {',
    '    if (!obj || typeof obj !== "object") return;',
    '    var keys = Object.keys(obj);',
    '    for (var i = 0; i < keys.length; i++) {',
    '      var k = keys[i];',
    '      if (typeof obj[k] === "function") collected[k] = obj[k];',
    '    }',
    '  }',
    '  addFrom(module.exports);',
    '  if (typeof TargetApp !== "undefined") addFrom(TargetApp);',
    '  var gKeys = Object.keys(this);',
    '  for (var gi = 0; gi < gKeys.length; gi++) {',
    '    var gk = gKeys[gi];',
    '    if (gk !== "fetch" && gk !== "module" && gk !== "exports" && gk !== "globalThis" && gk !== "self" && gk !== "console" && gk !== "__omnireaSerialize") {',
    '      if (typeof this[gk] === "function") collected[gk] = this[gk];',
    '    }',
    '  }',
    '  this.__omnireaCollected = collected;',
    '  var fnNames = Object.keys(collected);',
    '  var meta = Object.create(null);',
    '  for (var mi = 0; mi < fnNames.length; mi++) {',
    '    meta[fnNames[mi]] = collected[fnNames[mi]].length;',
    '  }',
    '  return JSON.stringify(meta);',
    '}).call(this);'
  ].join('\\n');

  vm.runInContext(harness, ctx, { timeout: 300 });
  vm.runInContext(userCode, ctx, { timeout: 500 });
  const meta = JSON.parse(vm.runInContext(collectMeta, ctx, { timeout: 300 }));
  return { ctx, meta };
}

function executeVectorsInVm(vmState, targetFnNames, encodedVectorsJson) {
  // Phase 1: Execute all vectors and schedule Promise/thenable captures.
  // Because ctx uses microtaskMode: 'afterEvaluate', microtasks settle synchronously
  // before runInContext returns (under the same 500ms V8 execution timeout).
  const invokePhase = [
    '(function() {',
    '  var collected = this.__omnireaCollected || Object.create(null);',
    '  var req = ' + JSON.stringify(targetFnNames) + ';',
    '  var rawVecs = JSON.parse(' + JSON.stringify(encodedVectorsJson) + ');',
    '  var slots = Object.create(null);',
    '  for (var fi = 0; fi < req.length; fi++) {',
    '    var fnName = req[fi];',
    '    var fn = collected[fnName];',
    '    var arity = fn ? fn.length : 1;',
    '    var arr = [];',
    '    for (var vi = 0; vi < rawVecs.length; vi++) {',
    '      var rawV = rawVecs[vi];',
    '      var args = [];',
    '      var take = Math.max(1, arity);',
    '      for (var ai = 0; ai < take && ai < rawV.length; ai++) {',
    '        args.push(rawV[ai] === "__OMNIREA_UNDEF__" ? undefined : rawV[ai]);',
    '      }',
    '      var threw = false;',
    '      var out;',
    '      var errName = "";',
    '      try {',
    '        out = fn.apply(undefined, args);',
    '      } catch (e) {',
    '        threw = true;',
    '        errName = (e && e.name) ? String(e.name) : String(e);',
    '      }',
    '      if (threw) {',
    '        arr.push({ kind: "throw", err: errName });',
    '        continue;',
    '      }',
    '      var isThenable = false;',
    '      try {',
    '        if (out instanceof Promise || (out !== null && (typeof out === "object" || typeof out === "function") && typeof out.then === "function")) {',
    '          isThenable = true;',
    '        }',
    '      } catch (te) {',
    '        isThenable = false;',
    '      }',
    '      if (isThenable) {',
    '        var slot = { kind: "promise", settled: false, ok: false, value: undefined, err: "" };',
    '        arr.push(slot);',
    '        (function(s, p) {',
    '          try {',
    '            Promise.resolve(p).then(',
    '              function(val) { s.settled = true; s.ok = true; s.value = val; },',
    '              function(rej) { s.settled = true; s.ok = false; s.err = (rej && rej.name) ? String(rej.name) : String(rej); }',
    '            );',
    '          } catch (pe) {',
    '            s.settled = true; s.ok = false; s.err = (pe && pe.name) ? String(pe.name) : String(pe);',
    '          }',
    '        })(slot, out);',
    '      } else {',
    '        try {',
    '          arr.push({ kind: "return", serialized: __omnireaSerialize(out) });',
    '        } catch (se) {',
    '          arr.push({ kind: "serialize_error", err: (se && se.name) ? String(se.name) : String(se) });',
    '        }',
    '      }',
    '    }',
    '    slots[fnName] = arr;',
    '  }',
    '  this.__omnireaRunSlots = slots;',
    '}).call(this);'
  ].join('\\n');

  // Phase 2: Canonicalize all settled async outcomes after microtask drain.
  const finalizePhase = [
    '(function() {',
    '  var slots = this.__omnireaRunSlots || Object.create(null);',
    '  var results = Object.create(null);',
    '  var fnNames = Object.keys(slots);',
    '  for (var fi = 0; fi < fnNames.length; fi++) {',
    '    var fnName = fnNames[fi];',
    '    var sArr = slots[fnName];',
    '    var outArr = [];',
    '    for (var vi = 0; vi < sArr.length; vi++) {',
    '      var item = sArr[vi];',
    '      if (item.kind === "promise") {',
    '        if (!item.settled) {',
    '          outArr.push({ kind: "pending_promise", err: "PendingPromise" });',
    '        } else if (item.ok) {',
    '          try {',
    '            var inner = __omnireaSerialize(item.value);',
    '            outArr.push({ kind: "return", serialized: JSON.stringify({ $t: "promise", v: inner }) });',
    '          } catch (se) {',
    '            outArr.push({ kind: "serialize_error", err: (se && se.name) ? String(se.name) : String(se) });',
    '          }',
    '        } else {',
    '          outArr.push({ kind: "return", serialized: JSON.stringify({ $t: "promise_rejected", err: item.err }) });',
    '        }',
    '      } else {',
    '        outArr.push(item);',
    '      }',
    '    }',
    '    results[fnName] = outArr;',
    '  }',
    '  this.__omnireaRunSlots = null;',
    '  return JSON.stringify(results);',
    '}).call(this);'
  ].join('\\n');

  vm.runInContext(invokePhase, vmState.ctx, { timeout: 500 });
  return JSON.parse(vm.runInContext(finalizePhase, vmState.ctx, { timeout: 500 }));
}

try {
  const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
  const refVm = initIsolatedModuleVm(payload.referenceCode);
  const candVm = initIsolatedModuleVm(payload.candidateCode);
  let shared = Object.keys(refVm.meta).filter((k) => typeof candVm.meta[k] === 'number');
  if (payload.onlyFunc) shared = shared.filter((k) => k === payload.onlyFunc);

  if (shared.length === 0) {
    process.stdout.write(JSON.stringify({
      status: 'FAIL',
      vectorsPerFunction: payload.vectors.length,
      totalChecks: 0,
      matched: 0,
      sharedFunctions: [],
      firstDivergence: null,
      details: payload.onlyFunc
        ? 'Function "' + payload.onlyFunc + '" not found in both candidate and reference.'
        : 'No shared callable functions found between candidate and reference.'
    }));
    process.exit(0);
  }

  const vecJson = encodeVectorsJson(payload.vectors);
  const refRun = executeVectorsInVm(refVm, shared, vecJson);
  const candRun = executeVectorsInVm(candVm, shared, vecJson);

  let totalChecks = 0;
  let matched = 0;
  let firstDivergence = null;
  let pendingPromiseFound = false;

  const formatItem = (item) => {
    if (!item) return 'missing';
    if (item.kind === 'return') return decodeCanonicalForDisplay(item.serialized);
    if (item.kind === 'throw') return 'throws ' + item.err;
    if (item.kind === 'pending_promise') return 'Promise<pending>';
    return item.kind + ': ' + item.err;
  };

  for (const fnName of shared) {
    const rArr = refRun[fnName] || [];
    const cArr = candRun[fnName] || [];
    const arity = refVm.meta[fnName] || 1;
    for (let i = 0; i < payload.vectors.length; i++) {
      totalChecks++;
      const rItem = rArr[i];
      const cItem = cArr[i];
      if ((rItem && rItem.kind === 'pending_promise') || (cItem && cItem.kind === 'pending_promise')) {
        pendingPromiseFound = true;
      }
      const same =
        rItem &&
        cItem &&
        rItem.kind !== 'pending_promise' &&
        cItem.kind !== 'pending_promise' &&
        rItem.kind !== 'serialize_error' &&
        cItem.kind !== 'serialize_error' &&
        rItem.kind === cItem.kind &&
        (rItem.kind === 'return' ? rItem.serialized === cItem.serialized : rItem.err === cItem.err);
      if (same) {
        matched++;
      } else if (!firstDivergence) {
        firstDivergence = {
          function: fnName,
          input: payload.vectors[i].slice(0, Math.max(1, arity)),
          expected: formatItem(rItem),
          actual: formatItem(cItem)
        };
      }
    }
  }

  process.stdout.write(JSON.stringify({
    status: firstDivergence ? 'FAIL' : 'VERIFIED',
    vectorsPerFunction: payload.vectors.length,
    totalChecks,
    matched,
    sharedFunctions: shared,
    firstDivergence,
    details: firstDivergence
      ? (pendingPromiseFound && (firstDivergence.expected === 'Promise<pending>' || firstDivergence.actual === 'Promise<pending>')
        ? 'Unresolvable pending Promise in ' + firstDivergence.function + '(' + JSON.stringify(firstDivergence.input) + '): async call did not settle within isolated VM.'
        : 'Divergence in ' + firstDivergence.function + '(' + JSON.stringify(firstDivergence.input) + '): expected ' + JSON.stringify(firstDivergence.expected) + ', got ' + JSON.stringify(firstDivergence.actual))
      : matched + '/' + totalChecks + ' differential VM vectors matched across ' + shared.length + ' shared function(s) (' + shared.join(', ') + ').'
  }));
} catch (err) {
  const timedOut = err && (err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT' || /timed out/i.test(String(err.message)));
  process.stdout.write(JSON.stringify({
    status: 'FAIL',
    vectorsPerFunction: 0,
    totalChecks: 0,
    matched: 0,
    sharedFunctions: [],
    firstDivergence: null,
    details: timedOut
      ? 'VM execution timed out (>500ms limit; infinite loop or excessive CPU blocked).'
      : 'Isolated VM error (' + (err && err.name ? err.name : 'Error') + '): ' + (err && err.message ? err.message : String(err))
  }));
}
`;

function getNodePermissionFlags() {
  const v = parseNodeVersion(process.versions.node);
  if (!v) return ['--permission'];
  if (v.major > 22 || (v.major === 22 && v.minor >= 13)) return ['--permission'];
  if (v.major >= 20) return ['--experimental-permission'];
  return [];
}

function generateDeterministicVectors(count = 200) {
  const vectors = [
    [''],
    ['a'],
    ['ABCD'],
    ['OMNIREA-2026'],
    ['AAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAv'],
    [null],
    ['__OMNIREA_UNDEF__'],
    [0],
    [42],
    [{}],
    [[1, 2, 3]],
    ['https://example.test/api', { ping: 1 }]
  ];
  let seed = 0x51a7f3c1;
  const nextRand = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  while (vectors.length < count) {
    const len = 1 + (nextRand() % 42);
    let s = '';
    for (let j = 0; j < len; j++) {
      s += String.fromCharCode(33 + (nextRand() % 90));
    }
    vectors.push([s, { seq: vectors.length }]);
  }
  return vectors.slice(0, count);
}

function runVmDifferential(candidatePath, referencePath, onlyFunc = null) {
  const referenceCode = fs.readFileSync(referencePath, 'utf-8');
  const candidateCode = fs.readFileSync(candidatePath, 'utf-8');
  const vectors = generateDeterministicVectors(200);
  const workerEnv =
    process.platform === 'win32'
      ? { SystemRoot: process.env.SystemRoot || 'C:\\Windows' }
      : {};
  const permFlags = getNodePermissionFlags();

  const res = spawnSync(process.execPath, [...permFlags, '-e', DIFF_WORKER_SOURCE], {
    input: JSON.stringify({ referenceCode, candidateCode, onlyFunc, vectors }),
    encoding: 'utf-8',
    shell: false,
    timeout: 8000,
    killSignal: 'SIGKILL',
    maxBuffer: 2 * 1024 * 1024,
    env: workerEnv
  });

  if (res.error && res.error.code === 'ETIMEDOUT') {
    return {
      status: 'FAIL',
      vectorsPerFunction: 0,
      totalChecks: 0,
      matched: 0,
      sharedFunctions: [],
      firstDivergence: null,
      details: 'Isolated worker process timed out (>8000ms; infinite loop or excessive CPU killed).'
    };
  }
  if (res.status !== 0 || !res.stdout) {
    const errText = (res.stderr || (res.error ? res.error.message : 'Unknown worker failure')).trim();
    return {
      status: 'FAIL',
      vectorsPerFunction: 0,
      totalChecks: 0,
      matched: 0,
      sharedFunctions: [],
      firstDivergence: null,
      details: `Isolated VM worker failed: ${errText.slice(0, 300)}`
    };
  }
  return JSON.parse(res.stdout);
}

function verifyFile(filePath, opts = {}) {
  if (!fs.existsSync(filePath)) {
    console.error(`Error: File "${filePath}" not found.`);
    process.exit(1);
  }
  const stat = fs.statSync(filePath);
  if (stat.isDirectory() || !stat.isFile()) {
    console.error(`Error: Target "${filePath}" is not a regular file (omnirea verify expects a single file, not a directory).`);
    process.exit(1);
  }
  if (opts.reference) {
    if (!fs.existsSync(opts.reference)) {
      console.error(`Error: Reference file "${opts.reference}" not found.`);
      process.exit(1);
    }
    const refStat = fs.statSync(opts.reference);
    if (refStat.isDirectory() || !refStat.isFile()) {
      console.error(`Error: Reference "${opts.reference}" is not a regular file.`);
      process.exit(1);
    }
  }

  let isBinary = false;
  let content = '';
  let refContent = null;
  try {
    const fd = fs.openSync(filePath, 'r');
    try {
      const probe = readBytesAt(fd, Math.min(stat.size, 8192), 0);
      isBinary = probe.includes(0);
    } finally {
      fs.closeSync(fd);
    }
    if (!isBinary) {
      content = fs.readFileSync(filePath, 'utf-8');
      if (opts.reference) {
        refContent = fs.readFileSync(opts.reference, 'utf-8');
      }
    }
  } catch (err) {
    console.error(`Error: Cannot read target or reference file (${err.code || err.message}).`);
    process.exit(1);
  }

  const funcs = isBinary ? [] : extractFunctionsFromSource(content);
  const refFuncs = refContent ? extractFunctionsFromSource(refContent) : [];

  const emptyFuncs = funcs.filter((f) => f.cleanBody.trim().length === 0);
  const stubPattern = /\b(?:TODO|FIXME|NOTSA_UNREACHABLE|unimplemented!|not\s+implemented)\b/i;
  const stubHits = funcs
    .filter((f) => stubPattern.test(f.rawBody))
    .map((f) => f.name);
  const trivialForwarders = funcs
    .filter(
      (f) =>
        f.lineCount <= 4 &&
        f.cyclomaticComplexity === 1 &&
        f.callees.length === 1 &&
        /plugin::Call|__stub|forward/i.test(f.cleanBody)
    )
    .map((f) => f.name);
  const tinyBodies = funcs.filter((f) => f.statementCount < 2).map((f) => f.name);

  const allCallees = [...new Set(funcs.flatMap((f) => f.callees))];
  const allConstants = [...new Set(funcs.flatMap((f) => f.constants))];
  const refConstants = [...new Set(refFuncs.flatMap((f) => f.constants))];
  const missingRefConstants = opts.reference
    ? refConstants.filter((c) => !allConstants.includes(c) && !content.includes(c))
    : [];
  const allBitwise = [...new Set(funcs.flatMap((f) => f.bitwiseOps))];
  const hasFloatOps = /\bMath\.|parseFloat\b|\//.test(stripComments(content));
  const hasNanToken = /\bNaN\b/.test(content);
  const hasNanGuard = /\b(?:isNaN|Number\.isNaN|Number\.isFinite)\b/.test(content);
  const paramFuncs = funcs.filter((f) => f.params.length > 0);
  const guardedParamFuncs = paramFuncs.filter((f) =>
    /\btypeof\b|===\s*null|!==\s*null|!\s*[a-zA-Z_$]|\btry\s*\{/.test(f.cleanBody)
  );

  let diffResult;
  if (isBinary) {
    diffResult = {
      status: 'SKIPPED',
      details: 'Native binary requires Tier-2 Unicorn Engine / REA verify_reconstruction (static check only).'
    };
  } else if (!opts.reference) {
    diffResult = {
      status: 'SKIPPED',
      details: 'Static audit only — pass --reference <original.js> to run live 200-vector VM differential fuzzing.'
    };
  } else {
    try {
      diffResult = runVmDifferential(filePath, opts.reference, opts.func || null);
    } catch (e) {
      diffResult = {
        status: 'FAIL',
        details: `VM differential harness error: ${e.message}`
      };
    }
  }

  const signals = [
    {
      id: 1,
      key: 'missing_implementation',
      name: 'Missing Implementation Check',
      status: isBinary
        ? 'SKIPPED'
        : funcs.length === 0 || emptyFuncs.length > 0
          ? 'FAIL'
          : 'PASS',
      details: isBinary
        ? 'Binary target; source-body check skipped.'
        : funcs.length === 0
          ? 'No function definitions extracted from candidate source.'
          : emptyFuncs.length > 0
            ? `Empty function body in: ${emptyFuncs.map((f) => f.name).join(', ')}`
            : `${funcs.length} non-empty function implementation(s) parsed.`
    },
    {
      id: 2,
      key: 'stub_markers',
      name: 'Stub & Unimplemented Marker Check',
      status: isBinary ? 'SKIPPED' : stubHits.length > 0 ? 'FAIL' : 'PASS',
      details: isBinary
        ? 'Binary target; marker scan skipped.'
        : stubHits.length > 0
          ? `Found stub/TODO markers in: ${stubHits.join(', ')}`
          : 'Zero TODO/FIXME/unimplemented stub markers detected.'
    },
    {
      id: 3,
      key: 'trivial_forwarding_stub',
      name: 'Trivial Forwarding Stub Check',
      status: isBinary ? 'SKIPPED' : trivialForwarders.length > 0 ? 'WARN' : 'PASS',
      details: isBinary
        ? 'Binary target; forwarding stub check skipped.'
        : trivialForwarders.length > 0
          ? `Possible trivial forwarder(s): ${trivialForwarders.join(', ')}`
          : 'No trivial hook-forwarding stubs detected.'
    },
    {
      id: 4,
      key: 'body_density',
      name: 'Function Body Density',
      status: isBinary ? 'SKIPPED' : tinyBodies.length > 0 ? 'WARN' : 'PASS',
      details: isBinary
        ? 'Binary target; body density skipped.'
        : tinyBodies.length > 0
          ? `Short (<2 statement) function(s): ${tinyBodies.join(', ')}`
          : `All ${funcs.length} function(s) have >=2 non-empty statements.`
    },
    {
      id: 5,
      key: 'control_flow_topology',
      name: 'Control-Flow Topology & Complexity',
      status: isBinary ? 'SKIPPED' : 'PASS',
      details: isBinary
        ? 'Native binary CFG requires Tier-2 Ghidra/IDA analysis.'
        : funcs
            .map((f) => `${f.name}: CC=${f.cyclomaticComplexity}, loops=${f.loopCount}`)
            .join('; ') || 'No functions.'
    },
    {
      id: 6,
      key: 'call_graph_surface',
      name: 'Outgoing Call-Graph Surface',
      status: isBinary ? 'SKIPPED' : 'PASS',
      details: isBinary
        ? 'Binary call graph requires Tier-2 REA procedure_callees.'
        : allCallees.length > 0
          ? `${allCallees.length} distinct callee(s): ${allCallees.slice(0, 12).join(', ')}`
          : 'Pure leaf functions (0 outgoing calls).'
    },
    {
      id: 7,
      key: 'numeric_and_crypto_constants',
      name: 'Numeric & Cipher Constants',
      status: isBinary ? 'SKIPPED' : missingRefConstants.length > 0 ? 'WARN' : 'PASS',
      details: isBinary
        ? 'Binary constants require Tier-2 disassembly.'
        : missingRefConstants.length > 0
          ? `Reference constant(s) absent in candidate: ${missingRefConstants.join(', ')}`
          : allConstants.length > 0
            ? `Observed constants: ${allConstants.slice(0, 15).join(', ')}`
            : 'No multi-digit numeric/hex constants observed.'
    },
    {
      id: 8,
      key: 'bitwise_and_endianness_ops',
      name: 'Bitwise, Modulus & Endianness Ops',
      status: isBinary ? 'SKIPPED' : 'PASS',
      details: isBinary
        ? 'Binary instruction encoding requires Tier-2 disassembly.'
        : allBitwise.length > 0
          ? `Operators observed: ${allBitwise.join(' ')}`
          : 'No bitwise/modulus operators in function bodies.'
    },
    {
      id: 9,
      key: 'floating_point_and_nan_guards',
      name: 'Floating-Point & NaN Guard Check',
      status: isBinary ? 'SKIPPED' : hasNanToken && !hasNanGuard ? 'WARN' : 'PASS',
      details: isBinary
        ? 'Binary FPU/SSE check requires Tier-2 disassembly.'
        : hasNanToken && !hasNanGuard
          ? 'NaN literal present without explicit isNaN/isFinite guard.'
          : hasFloatOps
            ? 'Arithmetic/Math operations present; no unguarded NaN tokens.'
            : 'Integer/string logic only.'
    },
    {
      id: 10,
      key: 'input_validation_and_error_paths',
      name: 'Input Validation & Guard Clauses',
      status:
        isBinary
          ? 'SKIPPED'
          : paramFuncs.length > 0 && guardedParamFuncs.length === 0
            ? 'WARN'
            : 'PASS',
      details: isBinary
        ? 'Binary error paths require Tier-2 CFG inspection.'
        : `${guardedParamFuncs.length}/${paramFuncs.length} parameterized function(s) include explicit input/type guards.`
    },
    {
      id: 11,
      key: 'differential_execution_equivalence',
      name: 'Differential Execution Equivalence',
      status: diffResult.status,
      details: diffResult.details
    }
  ];

  const failCount = signals.filter((s) => s.status === 'FAIL').length;
  const warnCount = signals.filter((s) => s.status === 'WARN').length;
  const skipCount = signals.filter((s) => s.status === 'SKIPPED').length;
  const passCount = signals.filter((s) => s.status === 'PASS' || s.status === 'VERIFIED').length;

  const verdict =
    failCount > 0
      ? 'FAIL'
      : diffResult.status === 'VERIFIED'
        ? 'VERIFIED_PASS'
        : 'STATIC_PASS';

  const report = {
    target: path.resolve(filePath),
    reference: opts.reference ? path.resolve(opts.reference) : null,
    mode: opts.reference
      ? 'Tier-2 Parity Verification (Static 10-Signal + Live VM Differential Fuzzing)'
      : 'Static Parity Audit (Pass --reference <orig.js> for Differential Verification)',
    timestamp: new Date().toISOString(),
    passed: failCount === 0,
    verdict,
    summary: { passed: passCount, warnings: warnCount, failed: failCount, skipped: skipCount },
    functions: funcs.map((f) => ({
      name: f.name,
      params: f.params,
      lineCount: f.lineCount,
      cyclomaticComplexity: f.cyclomaticComplexity,
      loopCount: f.loopCount,
      callees: f.callees,
      constants: f.constants
    })),
    differential: diffResult,
    signals
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    if (!report.passed) process.exitCode = 1;
    return;
  }

  printBanner();
  console.log(`[OmniREA Parity Verification Report]`);
  console.log(`Target:    ${filePath} (${stat.size} bytes)`);
  if (opts.reference) console.log(`Reference: ${opts.reference}`);
  console.log(`Mode:      ${report.mode}\n`);

  console.log(`[+] Extracted Functions (${funcs.length}):`);
  funcs.forEach((f) => {
    console.log(
      `    - ${f.name}(${f.params.join(', ')}) | lines=${f.lineCount} CC=${f.cyclomaticComplexity} loops=${f.loopCount}`
    );
  });

  console.log(`\n[+] 11-Signal Audit Matrix:`);
  signals.forEach((s) => {
    console.log(`    Signal ${String(s.id).padStart(2, '0')}: [${s.status.padEnd(8)}] ${s.name}`);
    console.log(`              -> ${s.details}`);
  });

  console.log(
    `\nVerdict: [${verdict}] (${passCount} passed, ${warnCount} warnings, ${failCount} failed, ${skipCount} skipped)\n`
  );
  if (!report.passed) process.exitCode = 1;
}

// ---------- Command: playbooks ----------

function listPlaybooks(opts = {}) {
  const playbooks = [
    ['01_getting_started', 'High-level binary identification, headers, sections & imports'],
    ['02_feature_tracing', 'Follow UI button clicks down to backend logic & syscalls'],
    ['03_native_binary_exploration', 'Deep triage of PE, ELF, and Mach-O executables'],
    ['04_software_cloning_and_parity', 'Clean-room reconstruction & 11-signal ReAgent parity'],
    ['05_game_logic_and_assets', 'Unity IL2CPP, Unreal Engine PAKs & game logic recovery'],
    ['06_wasm_portability', 'WebAssembly decompilation and browser portability'],
    ['07_firmware_and_embedded', 'IoT firmware triage, SquashFS extraction & memory maps'],
    ['08_android_and_mobile', 'APK auditing, JNI native library tracing & SSL unpinning'],
    ['09_kernel_and_drivers', 'Windows .sys / Linux .ko driver and IOCTL surface analysis'],
    ['10_vulnerability_research', '1-day patch diffing, memory corruption sinks & crash triage'],
    ['11_electron_and_javascript', 'ASAR bundle extraction, contextBridge audit & AST dataflow'],
    ['12_anti_cheat_and_licensing', 'Defensive analysis of DRM, licensing and anti-cheat checks'],
    ['13_hardware_and_dma_analysis', 'PCIe TLP sniffing, IOMMU protection & FPGA firmware'],
    ['14_protection_and_cryptanalysis', 'Defeating packers, string decryption & custom cipher recovery'],
    ['15_version_diffing_and_crashes', 'Cross-architecture diffing (x86_64 vs ARM64)'],
    ['16_mcp_and_agent_toolchains', 'Replicating closed-source AI agent toolchains & MCP servers']
  ];

  if (opts.json) {
    console.log(
      JSON.stringify(
        playbooks.map(([id, description]) => ({
          id,
          file: `playbooks/${id}.md`,
          description
        })),
        null,
        2
      )
    );
    return;
  }

  printBanner();
  console.log(`Integrated REAP Domain Playbooks (${playbooks.length} Templates Available):\n`);
  playbooks.forEach(([name, desc]) => {
    console.log(`  ${name.padEnd(36)} : ${desc}`);
  });
  console.log(`\nPlaybooks are located in: ./playbooks/\n`);
}

// ---------- Command: doctor ----------

function runDoctor(opts = {}) {
  const probes = [
    { name: 'Node.js', bin: 'node', args: ['--version'] },
    { name: 'Git', bin: 'git', args: ['--version'] },
    { name: 'Ripgrep (rg)', bin: 'rg', args: ['--version'] },
    {
      name: 'PowerShell / Shell',
      bin: process.platform === 'win32' ? 'powershell' : 'sh',
      args:
        process.platform === 'win32'
          ? ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.ToString()']
          : ['-c', 'echo ok']
    },
    {
      name: 'dumpbin (MSVC)',
      bin: 'dumpbin',
      args: ['/?'],
      fallback: findVsDumpbinOnWindows,
      acceptResult: (r) => !r.error && (r.ok || /COFF\/PE Dumper/i.test(r.stdout + r.stderr))
    },
    { name: 'objdump', bin: 'objdump', args: ['--version'] },
    { name: 'llvm-objdump', bin: 'llvm-objdump', args: ['--version'] },
    { name: 'readelf', bin: 'readelf', args: ['--version'] },
    { name: 'strings', bin: 'strings', args: ['--version'] },
    { name: 'Frida CLI', bin: 'frida', args: ['--version'] },
    { name: 'Ghidra (GHIDRA_INSTALL_DIR)', env: 'GHIDRA_INSTALL_DIR' }
  ];

  const results = probes.map((t) => {
    if (t.env) {
      const val = process.env[t.env];
      return {
        name: t.name,
        installed: Boolean(val && fs.existsSync(val)),
        status: val ? `CONFIGURED (${val})` : 'NOT_SET',
        path: val || null
      };
    }
    const p = probeExecutable(t.bin, t.args, t.fallback || null, t.acceptResult || null);
    return {
      name: t.name,
      installed: p.installed,
      status: p.installed ? (p.note ? `INSTALLED (${p.note})` : 'INSTALLED') : 'NOT_FOUND',
      path: p.path
    };
  });

  const schemaCount = getBundledSchemaCount();
  const reaSpec = resolveReaMcpServer();
  const report = {
    version: VERSION,
    platform: process.platform,
    nodeVersion: process.versions.node,
    recommendedReaPackage: reaSpec.pkgSpec,
    reaNodeCompatible: reaSpec.compatible,
    bundledSchemas: schemaCount,
    tools: results
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  printBanner();
  console.log(`OmniREA System Environment Doctor (Node.js v${process.versions.node})\n`);
  results.forEach((r) => {
    const indicator = r.installed ? '✓' : '✗';
    console.log(`  [${indicator}] ${r.name.padEnd(30)} : ${r.status}`);
  });
  console.log(
    `  [${schemaCount > 0 ? '✓' : '✗'}] ${'Bundled REA MCP Schemas'.padEnd(30)} : ${
      schemaCount > 0 ? `READY (${schemaCount} v6.7 schemas bundled)` : 'MISSING'
    }`
  );
  console.log(
    `  [${reaSpec.compatible ? '✓' : '!'}] ${'REA MCP Runtime Match'.padEnd(30)} : ${reaSpec.pkgSpec} (Node v${reaSpec.nodeVersion})`
  );
  console.log('\nDoctor evaluation complete.\n');
}

// ---------- Command: setup (Safe, Backed Up, Dry-Run, Runtime-Aware) ----------

function backupAndWriteFile(filePath, content, opts = {}) {
  const exists = fs.existsSync(filePath);
  if (exists) {
    const current = fs.readFileSync(filePath, 'utf-8');
    if (current === content) {
      console.log(`    ✓ Already up-to-date: ${filePath}`);
      return { action: 'unchanged', path: filePath };
    }
  }
  if (opts.dryRun) {
    if (exists) {
      console.log(`    [DRY-RUN] Would back up ${filePath} -> ${filePath}.omnirea.bak`);
    }
    console.log(`    [DRY-RUN] Would write ${filePath}`);
    return { action: 'dry-run', path: filePath };
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  if (exists) {
    fs.copyFileSync(filePath, `${filePath}.omnirea.bak`);
    console.log(`    ✓ Backed up existing file to ${filePath}.omnirea.bak`);
  }
  fs.writeFileSync(filePath, content, 'utf-8');
  return { action: exists ? 'updated' : 'created', path: filePath };
}

function mergeMcpJsonConfig(configPath, reaSpec, opts = {}) {
  let conf = {};
  if (fs.existsSync(configPath)) {
    try {
      conf = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    } catch (e) {
      console.log(`    ! Could not parse existing ${configPath} (${e.message}); skipping to avoid data loss.`);
      return { action: 'skipped-parse-error', path: configPath };
    }
  }
  if (!conf || typeof conf !== 'object' || Array.isArray(conf)) {
    conf = {};
  }
  conf.mcpServers = conf.mcpServers && typeof conf.mcpServers === 'object' ? conf.mcpServers : {};

  if (conf.mcpServers.rea && isExistingReaConfigValid(conf.mcpServers.rea) && !opts.force) {
    console.log(`    ✓ Preserved existing valid REA MCP registration in ${configPath} (pass --force to replace)`);
    return { action: 'preserved', path: configPath };
  }

  conf.mcpServers.rea = reaSpec.serverEntry;
  const serialized = `${JSON.stringify(conf, null, 2)}\n`;
  const res = backupAndWriteFile(configPath, serialized, opts);
  if (!opts.dryRun && res.action !== 'unchanged') {
    console.log(`    ✓ Registered ${reaSpec.pkgSpec} (mcp) in ${configPath}`);
  }
  return res;
}

function deployProtocolRule(srcRulePath, destRulePath, opts = {}) {
  if (!fs.existsSync(srcRulePath)) return { action: 'missing-source', path: destRulePath };
  const newContent = fs.readFileSync(srcRulePath, 'utf-8');
  if (fs.existsSync(destRulePath)) {
    const existing = fs.readFileSync(destRulePath, 'utf-8');
    if (existing === newContent) {
      console.log(`    ✓ Already up-to-date: ${destRulePath}`);
      return { action: 'unchanged', path: destRulePath };
    }
    if (!existing.includes('OmniREA Assistant Protocol') && !opts.force) {
      console.log(`    ! Protected existing custom ${destRulePath} (pass --force to back up and replace)`);
      return { action: 'protected', path: destRulePath };
    }
  }
  const res = backupAndWriteFile(destRulePath, newContent, opts);
  if (!opts.dryRun && res.action !== 'unchanged') {
    console.log(`    ✓ Deployed protocol file: ${destRulePath}`);
  }
  return res;
}

function copyDirSafe(src, dest, opts = {}) {
  let copied = 0;
  let skipped = 0;
  const walk = (s, d) => {
    const entries = fs.readdirSync(s, { withFileTypes: true });
    for (const entry of entries) {
      const sp = path.join(s, entry.name);
      const dp = path.join(d, entry.name);
      if (entry.isDirectory()) {
        walk(sp, dp);
      } else if (entry.isFile()) {
        const exists = fs.existsSync(dp);
        if (exists && !opts.force && opts.onlyMissing) {
          skipped++;
          continue;
        }
        if (!opts.dryRun) {
          fs.mkdirSync(path.dirname(dp), { recursive: true });
          fs.copyFileSync(sp, dp);
        }
        copied++;
      }
    }
  };
  walk(src, dest);
  return { copied, skipped };
}

function getClaudeDesktopConfigPath(homeDir) {
  if (process.platform === 'win32') {
    const appData = process.env.OMNIREA_HOME_OVERRIDE
      ? path.join(homeDir, 'AppData', 'Roaming')
      : process.env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
    return path.join(appData, 'Claude', 'claude_desktop_config.json');
  }
  if (process.platform === 'darwin') {
    return path.join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  }
  return path.join(homeDir, '.config', 'Claude', 'claude_desktop_config.json');
}

function runSetup(target = 'auto', opts = {}) {
  const schemaCount = getBundledSchemaCount();
  const reaSpec = resolveReaMcpServer(opts);
  const homeDir = getHomeDir();
  const cwd = process.cwd();
  let installedCount = 0;

  printBanner();
  console.log(
    `OmniREA Turnkey AI Assistant Installer (Target: ${target.toUpperCase()}${opts.dryRun ? ' | DRY-RUN' : ''})\n`
  );
  console.log(`Selected REA MCP Server: npx -y ${reaSpec.pkgSpec} mcp (Node v${reaSpec.nodeVersion})`);
  if (!reaSpec.compatible) {
    console.log(`  ! Warning: REA MCP requires Node.js >=22.19.0 (detected v${reaSpec.nodeVersion}). Tier-1 CLI still works.`);
  }
  console.log('');

  // 1. Antigravity (~/.gemini/)
  const geminiDir = path.join(homeDir, '.gemini');
  if (target === 'auto' || target === 'antigravity' || target === 'all') {
    if (fs.existsSync(geminiDir) || target === 'antigravity') {
      console.log(`[+] Configuring Google Antigravity & Gemini CLI (${geminiDir})...`);

      const srcSkillsDir = path.join(ROOT_DIR, 'skills');
      const targetSkillsDir = path.join(geminiDir, 'config', 'skills');
      if (fs.existsSync(srcSkillsDir)) {
        const res = copyDirSafe(srcSkillsDir, targetSkillsDir, opts);
        console.log(
          `    ${opts.dryRun ? '[DRY-RUN] Would install' : '✓ Installed'} 3 skills (${res.copied} files) into ${targetSkillsDir}`
        );
      }

      const srcAntigravityRule = path.join(ROOT_DIR, 'rules', 'ANTIGRAVITY.md');
      const destAntigravityRule = path.join(geminiDir, 'config', 'rules', 'omnirea-protocol.md');
      deployProtocolRule(srcAntigravityRule, destAntigravityRule, opts);

      const srcMcpDir = path.join(ROOT_DIR, 'mcp', 'rea');
      const targetMcpDir = path.join(geminiDir, 'antigravity', 'mcp', 'rea');
      if (fs.existsSync(srcMcpDir)) {
        const res = copyDirSafe(srcMcpDir, targetMcpDir, { ...opts, onlyMissing: true });
        console.log(
          `    ${opts.dryRun ? '[DRY-RUN] Would sync' : '✓ Synced'} REA MCP schemas into ${targetMcpDir} (${res.copied} copied, ${res.skipped} preserved)`
        );
      }

      const antigravityMcpConfig = path.join(geminiDir, 'config', 'mcp_config.json');
      mergeMcpJsonConfig(antigravityMcpConfig, reaSpec, opts);
      installedCount++;
    }
  }

  // 2. Global Cursor (~/.cursor/mcp.json) in auto mode; workspace .cursor in cursor/workspace mode
  if (target === 'auto' || target === 'all') {
    const globalCursorDir = path.join(homeDir, '.cursor');
    if (fs.existsSync(globalCursorDir)) {
      console.log(`[+] Configuring global Cursor MCP (${globalCursorDir})...`);
      mergeMcpJsonConfig(path.join(globalCursorDir, 'mcp.json'), reaSpec, opts);
      installedCount++;
    }
  }

  if (target === 'cursor' || target === 'workspace' || target === 'all') {
    console.log(`[+] Configuring Cursor IDE in workspace (${cwd})...`);
    deployProtocolRule(
      path.join(ROOT_DIR, 'rules', '.cursorrules'),
      path.join(cwd, '.cursorrules'),
      opts
    );
    mergeMcpJsonConfig(path.join(cwd, '.cursor', 'mcp.json'), reaSpec, opts);
    installedCount++;
  }

  // 3. Claude Desktop (user-level) + Claude Code (workspace CLAUDE.md only when requested)
  if (target === 'auto' || target === 'claude' || target === 'workspace' || target === 'all') {
    const claudeDesktopConfig = getClaudeDesktopConfigPath(homeDir);
    if (claudeDesktopConfig && fs.existsSync(path.dirname(claudeDesktopConfig))) {
      console.log(`[+] Configuring Claude Desktop (${path.dirname(claudeDesktopConfig)})...`);
      mergeMcpJsonConfig(claudeDesktopConfig, reaSpec, opts);
      installedCount++;
    }
    if (target === 'claude' || target === 'workspace' || target === 'all') {
      console.log(`[+] Configuring Claude Code in workspace (${cwd})...`);
      deployProtocolRule(
        path.join(ROOT_DIR, 'rules', 'CLAUDE.md'),
        path.join(cwd, 'CLAUDE.md'),
        opts
      );
      installedCount++;
    }
  }

  // 4. Mirror skills & playbooks into project workspace ONLY when target === 'workspace'
  if (target === 'workspace' && path.resolve(cwd) !== path.resolve(ROOT_DIR)) {
    console.log(`[+] Mirroring skills/ and playbooks/ into workspace (${cwd})...`);
    const sRes = copyDirSafe(path.join(ROOT_DIR, 'skills'), path.join(cwd, 'skills'), {
      ...opts,
      onlyMissing: true
    });
    const pRes = copyDirSafe(path.join(ROOT_DIR, 'playbooks'), path.join(cwd, 'playbooks'), {
      ...opts,
      onlyMissing: true
    });
    console.log(
      `    ${opts.dryRun ? '[DRY-RUN] Would mirror' : '✓ Mirrored'} skills (${sRes.copied} files) and playbooks (${pRes.copied} files)`
    );
  }

  console.log(`\n========================================================`);
  console.log(
    `${opts.dryRun ? 'Dry-Run Complete (zero files modified)' : 'OmniREA Setup Complete'} (${installedCount} target(s) evaluated)`
  );
  console.log(`  - Live Tier-2 MCP:  npx -y ${reaSpec.pkgSpec} mcp`);
  console.log(`  - Offline Catalog:  ${schemaCount} bundled REA v6.7 schemas (mcp/rea/)`);
  console.log(`  - Domain Playbooks: 16 REAP playbooks (playbooks/)`);
  console.log(`  - Safe Mode:        Existing configs backed up (*.omnirea.bak); auto mode never pollutes cwd`);
  console.log(`========================================================\n`);
}

// ---------- CLI Argument Parser ----------

function parseCliArgs(argv) {
  const flags = {
    json: false,
    deep: false,
    dryRun: false,
    force: false,
    reference: null,
    func: null,
    reaVersion: null
  };
  const positional = [];

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') flags.json = true;
    else if (a === '--deep' || a === '-d') flags.deep = true;
    else if (a === '--dry-run' || a === '-n') flags.dryRun = true;
    else if (a === '--force' || a === '-f') flags.force = true;
    else if (a === '--reference' && argv[i + 1]) flags.reference = argv[++i];
    else if (a === '--func' && argv[i + 1]) flags.func = argv[++i];
    else if (a === '--rea-version' && argv[i + 1]) flags.reaVersion = argv[++i];
    else positional.push(a);
  }
  return { command: positional[0] || 'help', positional: positional.slice(1), flags };
}

const { command, positional, flags } = parseCliArgs(process.argv.slice(2));

switch (command) {
  case 'setup':
  case 'install':
  case 'init':
    runSetup(positional[0] || 'auto', flags);
    break;
  case 'scan':
  case 'recon':
    if (!positional[0]) {
      console.error('Error: Please provide a file or directory to scan.');
      process.exit(1);
    }
    scanFile(positional[0], flags);
    break;
  case 'triage':
    if (!positional[0]) {
      console.error('Error: Please provide a file, directory, or .asar to triage.');
      process.exit(1);
    }
    triageFile(positional[0], flags);
    break;
  case 'verify':
  case 'parity':
    if (!positional[0]) {
      console.error('Error: Please provide a file to verify.');
      process.exit(1);
    }
    verifyFile(positional[0], flags);
    break;
  case 'playbooks':
    listPlaybooks(flags);
    break;
  case 'doctor':
    runDoctor(flags);
    break;
  case 'version':
  case '-v':
  case '--version':
    console.log(`OmniREA v${VERSION}`);
    break;
  case 'help':
  case '-h':
  case '--help':
  default:
    printHelp();
    break;
}
