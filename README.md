# OmniREA: Two-Tier Autonomous Reverse Engineering Framework

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/yashh1323/omnirea)](https://github.com/yashh1323/omnirea/releases)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](https://nodejs.org)
[![Architecture](https://img.shields.io/badge/Architecture-Two--Tier%20Hybrid-orange.svg)](#the-two-tier-architecture)

</div>

---

## Table of Contents
- [The Actual Problem](#the-actual-problem)
- [The Two-Tier Architecture](#the-two-tier-architecture)
- [Empirical Benchmarks (Live Local Measurements)](#empirical-benchmarks-live-local-measurements)
- [1-Click Turnkey AI Assistant Setup](#1-click-turnkey-ai-assistant-setup)
- [Manual Copy-and-Paste MCP Configuration](#manual-copy-and-paste-mcp-configuration)
- [3 Ready-to-Paste Agent Magic Prompts](#3-ready-to-paste-agent-magic-prompts)
- [Standalone Terminal Commands](#standalone-terminal-commands)
- [The Two Tiers in Detail](#the-two-tiers-in-detail)
- [The 16 REAP Domain Playbooks](#the-16-reap-domain-playbooks)
- [Output Standard: The Tri-Bucket Format](#output-standard-the-tri-bucket-format)
- [Acknowledgments & Upstream Projects](#acknowledgments--upstream-projects)
- [Contributing](#contributing)
- [License](#license)

---

## The Actual Problem

Most AI reverse engineering setups hit one of two walls:

1. **The MCP Schema Dump**: You connect a 200+ tool MCP server up front. Before your agent inspects a single byte, `tools/list` delivers **3.39 MB of JSON** (`~887,571` est. tokens at 4 B/tok across 213 tools, or `836.9 KB` / `~214,245` est. tokens for input schemas alone), and cold MCP boot + AST analysis takes seconds even for a quick endpoint check.
2. **The Dumb Grep Trap**: You drop MCP completely and rely only on `strings` and `grep`. That finds an unencrypted URL in milliseconds—until you hit packed PE sections, obfuscated control flow, or clean-room code reconstruction where regex cannot prove two functions behave identically.

**OmniREA stops forcing a choice between those two extremes.**

It wires a **Two-Tier Pipeline**:
- **Tier 1 (Zero-MCP Fast Path)**: Magic-byte + PE/ELF/Mach-O/ASAR header inspection, Shannon entropy, chunked windowed regex triage (`±60` char context + byte offsets), and cross-platform CLI cheatsheets with **0 upfront MCP schemas**.
- **Tier 2 (Deep Verification & REA MCP)**: Live `rea-agents` MCP server (`rea-agents@6.7.0` with 213 tools on Node `>=22.19`, or `rea-agents@7.0.0` with 274 tools on Node `>=22.23.4`) paired with an honest **11-signal static + 200-vector zero-permission `node:vm` differential parity verifier** (`omnirea verify --reference`) and ReAgent Unicorn CPU emulation workflows.

```mermaid
flowchart TD
    Target[Target Binary / APK / Electron ASAR / Bundle] --> Router{Complexity & Task Check}

    subgraph Tier1 [Tier 1: Fast Path - Zero-MCP CLI]
        Router -->|Format / Entropy / Windowed Triage / ASAR| FastPath[omnirea scan & triage]
        FastPath --> TriageDone[Fast JSON Output: 0 Upfront MCP Schemas]
    end

    subgraph Tier2 [Tier 2: Deep Path - REA MCP + ReAgent Parity]
        Router -->|Decompilation / CFG / Clean-Room Proof| Escalate[Escalate to Tier 2]
        Escalate --> MCP[Live rea-agents MCP + Ghidra / IDA / Frida]
        MCP --> Parity[11-Signal Parity Audit & VM / Unicorn Differential Proof]
    end

    TriageDone -.->|Need Formal Proof?| Escalate
```

---

## Empirical Benchmarks (Live Local Measurements)

Measured directly on **Windows 11 (AMD Ryzen 7 7435HS, Node.js v22.23.2)** against a live **REA v6.7.0 MCP server** (`scripts/rea.mjs mcp`) and validated `--json` OmniREA outputs. Zero estimated or borrowed numbers—reproduce locally with `npm run bench` and `npm run bench:compare`:

<p align="center">
  <img src="assets/benchmark-chart.svg" alt="OmniREA vs Live REA v6.7 MCP Empirical Benchmark Chart" width="100%">
</p>

### 1. Head-to-Head vs Live REA v6.7.0 MCP (`test/fixtures/sample-app` & `cmd.exe`)

| Metric | Live REA v6.7.0 MCP (Measured) | OmniREA Tier-1 Fast Path (Measured) | OmniREA Tier-2 Verify (Measured) |
| :--- | :---: | :---: | :---: |
| **Upfront Tool Schema Wire Payload** | 3,550,285 B (3.39 MB, 213 tools) | **0 B (0 tools)** | **On-demand only** |
| **Est. Schema Tokens (@ 4 B/tok)** | ~887,571 (wire) / ~214,245 (input-only) | **0 tokens** | **On-demand only** |
| **JS App Triage Latency (`sample-app`)** | 15,633.3 ms cold (5,296.4 ms warm RPC) | **70.2 ms** (222.7× cold / 75.4× warm) | **1,087.6 ms** (400 VM checks) |
| **JS Analysis Valid JSON Payload** | 940,831 B (918.8 KB AST graph) | **3,228 B** (99.66% smaller) | **3,778 B** |
| **PE Binary Check (`cmd.exe` - 332 KB)** | 10,367.1 ms cold (30.2 ms warm RPC, 28,929 B) | **66.5 ms** cold (**1,528 B** JSON) | Escalates on demand |

### 2. Local Micro-Benchmarks (`npm run bench`, 5-pass JSON Averages)

| Operation & Target | Measured Latency (5-pass avg) | Valid JSON Payload | Est. Tokens (@ 4 B/tok) |
| :--- | :---: | :---: | :---: |
| **Bundled REA Input Schemas (`mcp/rea/`, 213 files)** | Static disk catalog | 856,979 B (836.9 KB) | ~214,245 |
| **OmniREA `scan --json` (`cmd.exe`)** | **203.8 ms** | **1,528 B** | ~382 |
| **OmniREA `triage --json` (`bundle.js`)** | **176.4 ms** | **2,131 B** | ~533 |
| **OmniREA `verify --reference --json` (400 VM checks)** | **345.0 ms** | **3,778 B** | ~945 |

*Notes: Token estimates use a single transparent `bytes / 4` formula everywhere. Live REA MCP measurements average 3 fresh JSON-RPC stdio sessions; OmniREA measurements average 5 cold subprocess executions validated via `JSON.parse()`.*

### 3. Client Differences & Limitations

How much of the upfront `3.39 MB` schema payload hits model context depends on the MCP host:

- **Clients without lazy tool search (or with hard tool caps):** Hosts that load every `tools/list` schema upfront pay the full context cost, or silently cap/truncate tool lists at 40–100 tools so later REA tools are never exposed to the model.
- **Clients with deferred tool search & large-result spilling (e.g., Claude Code):** Tool search loads only tool names and server instructions at startup (`213` REA tool names alone measure `4,429 B` / `~1,107` est. tokens; names + descriptions measure `113,282 B` / `~28,321` est. tokens) and writes text results over `50,000` characters to disk instead of injecting them directly into context. Even in those clients, Tier 1 still avoids the `15.6 s` cold start, `5.3 s` warm RPC latency, extra read/grep turns over a `940 KB` dumped AST file, and neighbor-tool search collisions across 213 similarly named tools.

---

## 1-Click Turnkey AI Assistant Setup

Run OmniREA directly from GitHub with zero cloning (note: `--allow-git=all` is required by npm 12+ when fetching `github:` packages; npm 10/11 ignore the flag):

```bash
# Preview every file write and backup first (zero disk changes):
npx --yes --allow-git=all github:yashh1323/omnirea setup --dry-run

# Auto-detect and wire user-level AI clients safely (backs up existing configs):
npx --yes --allow-git=all github:yashh1323/omnirea setup
```

Or install globally once so `omnirea` is available everywhere on `PATH`:

```bash
npm install -g --allow-git=all github:yashh1323/omnirea
omnirea setup
```

Prefer cloning directly? Works on every Node/npm version with zero extra flags:

```bash
git clone https://github.com/yashh1323/omnirea.git
cd omnirea && npm install -g .
omnirea setup
```

Target specific environments explicitly:

```bash
omnirea setup antigravity   # Installs skills, omnirea-protocol.md, 213 schemas & merges ~/.gemini/config/mcp_config.json
omnirea setup cursor        # Merges .cursor/mcp.json & deploys .cursorrules in current workspace
omnirea setup claude        # Merges claude_desktop_config.json & deploys CLAUDE.md in current workspace
omnirea setup workspace     # Configures current workspace (.cursor, .cursorrules, CLAUDE.md, skills/, playbooks/)
```

### Safety Guarantees Built into `omnirea setup`:
- **No accidental overwrites**: Existing configs (`mcp_config.json`, `.cursor/mcp.json`, `claude_desktop_config.json`) are parsed, merged so all unrelated `mcpServers` are preserved, and backed up to `<file>.omnirea.bak` before modification.
- **No CWD pollution in `auto` mode**: Default `omnirea setup` only updates detected user-level AI client directories (`~/.gemini/`, Claude Desktop, `~/.cursor/`). Workspace files are written only when you explicitly run `cursor`, `claude`, or `workspace`.
- **Custom rule protection**: Existing non-OmniREA `.cursorrules` or `CLAUDE.md` files are preserved unless you pass `--force`.
- **Runtime-aware REA pinning**: Automatically selects `rea-agents@7.0.0` (274 tools) on Node `>=22.23.4` / `>=24.22.1` / `>=26.12.1`, or `rea-agents@6.7.0` (213 tools) on Node `22.19–22.23.3` / `24.11–24.22.0` so REA's runtime gate never crashes on launch. Override anytime with `--rea-version <ver>`.

---

## Manual Copy-and-Paste MCP Configuration

If you prefer configuring your AI assistant manually (note the required `"mcp"` subcommand argument):

> **Version note**: Use `rea-agents@6.7.0` on Node.js `>=22.19.0` (213 tools, matches `mcp/rea/`). On Node.js `>=22.23.4` or `>=24.22.1`, you can substitute `rea-agents@7.0.0` for 274 tools.

### Google Antigravity (`~/.gemini/config/mcp_config.json`)
```json
{
  "mcpServers": {
    "rea": {
      "command": "npx",
      "args": ["-y", "rea-agents@6.7.0", "mcp"]
    }
  }
}
```

### Cursor IDE (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "rea": {
      "command": "npx",
      "args": ["-y", "rea-agents@6.7.0", "mcp"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "rea": {
      "command": "npx",
      "args": ["-y", "rea-agents@6.7.0", "mcp"]
    }
  }
}
```

---

## 3 Ready-to-Paste Agent Magic Prompts

Copy and paste these prompts directly into Cursor, Claude, or Antigravity:

### 1. Instant Application Triage
```markdown
Analyze the main components, entry points, and high-confidence attack surface of <target>.
Separate your findings into Confirmed Facts (with byte offsets or Evidence IDs), Inferences, and Residual Unknowns.
Do not execute the binary.
```

### 2. Secret & Endpoint Hunting
```markdown
Run windowed triage on <target> for hardcoded credentials, authorization headers, private API routes, and cloud storage URLs.
Report exact byte offsets and ±60 characters of surrounding context for each match.
```

### 3. Clean-Room Algorithmic Reconstruction
```markdown
Decompile <target_function> from <target_binary> and reconstruct it in clean-room code.
Produce a CLONE_SPEC.md verifying equivalence across the 11 ReAgent parity signals and differential execution vectors.
```

---

## Standalone Terminal Commands

After installing globally (`npm install -g --allow-git=all github:yashh1323/omnirea`) or prefixing with `npx --yes --allow-git=all github:yashh1323/omnirea`:

```bash
# Detect magic bytes, PE/ELF/Mach-O/ASAR/WASM architecture, hashes & directory breakdown
omnirea scan ./target-binary.exe --deep --json
omnirea scan ./extracted-app/ --json

# Chunked windowed extraction (±60 char context + byte offsets) across files, dirs, or .asar
omnirea triage ./test/fixtures/sample-app --json
omnirea triage ./app.asar --json

# Honest 11-signal static parity audit (Signal 11 skipped without --reference)
omnirea verify ./candidate.js --json

# Full 11-signal parity + 200-vector zero-permission node:vm differential equivalence proof
omnirea verify ./test/fixtures/sample-app/reconstructed.js --reference ./test/fixtures/sample-app/bundle.js --json

# Audit local toolchains (including VS BuildTools dumpbin) & REA Node compatibility
omnirea doctor

# List all 16 domain playbooks
omnirea playbooks
```

---

## The Two Tiers in Detail

### Tier 1: Fast CLI Reconnaissance (Zero MCP Overhead)
* **Native Magic & Header Parsing**: PE/COFF architecture & section tables, ELF class/machine, Mach-O vs Java `.class` disambiguation, native Electron `.asar` Pickle JSON header parsing, APK/IPA detection, WASM, and SQLite.
* **Deep Static Inspection (`--deep`)**: Shannon byte entropy (`>7.2` packing alerts), bounded native tool probes (`dumpbin /dependents` on Windows, `readelf -h` on Linux), and mapped Tier-2 escalation toolchains.
* **Bounded Windowed Triage**: Streams files in 4 MB chunks (512 B overlap, 64 MB cap), traverses hidden `.vite/` and `.webpack/` bundler directories, reads `.asar` archives natively, and emits `{ value, file, offset, context }` (`±60` chars).
* **Cross-Platform Matrix**: See [cheatsheets/cross-platform-cli.md](cheatsheets/cross-platform-cli.md).

### Tier 2: Deep Formal Verification (`rea-agents` MCP + ReAgent Parity)
* **Live REA MCP Server**: Registers `rea-agents@6.7.0` (213 tools, matching the 213 bundled offline schemas in `mcp/rea/`) or `rea-agents@7.0.0` (274 tools on Node `>=22.23.4`).
* **Real 11-Signal Parity Verifier (`omnirea verify`)**: Evaluates 10 real static code checks (missing bodies, `TODO`/`FIXME` stubs, trivial forwarders, body density, cyclomatic complexity, call graph, constants, bitwise/modulus ops, NaN guards, input guards) plus Signal 11 live 200-vector `node:vm` differential fuzzing when `--reference` is provided (and honestly reports `SKIPPED` when omitted or on native binaries requiring Unicorn Engine).
* **Deliverable Artifact**: Produces `CLONE_SPEC.md` with type signatures, Tri-Bucket evidence, and verification harnesses. See [skills/deep-verify/SKILL.md](skills/deep-verify/SKILL.md).

---

## The 16 REAP Domain Playbooks

| # | Playbook | Focus Area |
|---|---|---|
| **01** | [`01_getting_started.md`](playbooks/01_getting_started.md) | First look at an unfamiliar app, attack surface & entry points |
| **02** | [`02_feature_tracing.md`](playbooks/02_feature_tracing.md) | Follow UI button clicks down to backend logic & syscalls |
| **03** | [`03_native_binary_exploration.md`](playbooks/03_native_binary_exploration.md) | Deep triage of PE, ELF, and Mach-O executables |
| **04** | [`04_software_cloning_and_parity.md`](playbooks/04_software_cloning_and_parity.md) | Clean-room reconstruction & 11-signal ReAgent parity |
| **05** | [`05_game_logic_and_assets.md`](playbooks/05_game_logic_and_assets.md) | Unity IL2CPP, Unreal Engine PAKs & game logic recovery |
| **06** | [`06_wasm_portability.md`](playbooks/06_wasm_portability.md) | WebAssembly decompilation and browser portability |
| **07** | [`07_firmware_and_embedded.md`](playbooks/07_firmware_and_embedded.md) | IoT firmware triage, SquashFS extraction & memory maps |
| **08** | [`08_android_and_mobile.md`](playbooks/08_android_and_mobile.md) | APK auditing, JNI native library tracing & SSL unpinning |
| **09** | [`09_kernel_and_drivers.md`](playbooks/09_kernel_and_drivers.md) | Windows `.sys` / Linux `.ko` driver and IOCTL surface analysis |
| **10** | [`10_vulnerability_research.md`](playbooks/10_vulnerability_research.md) | 1-day patch diffing, memory corruption sinks & crash triage |
| **11** | [`11_electron_and_javascript.md`](playbooks/11_electron_and_javascript.md) | ASAR bundle extraction, contextBridge audit & AST dataflow |
| **12** | [`12_anti_cheat_and_licensing.md`](playbooks/12_anti_cheat_and_licensing.md) | Defensive analysis of DRM, licensing, and anti-cheat checks |
| **13** | [`13_hardware_and_dma_analysis.md`](playbooks/13_hardware_and_dma_analysis.md) | PCIe TLP sniffing, IOMMU protection & FPGA firmware |
| **14** | [`14_protection_and_cryptanalysis.md`](playbooks/14_protection_and_cryptanalysis.md) | Defeating packers, string decryption & custom cipher recovery |
| **15** | [`15_version_diffing_and_crashes.md`](playbooks/15_version_diffing_and_crashes.md) | Cross-architecture diffing (x86_64 vs ARM64) |
| **16** | [`16_mcp_and_agent_toolchains.md`](playbooks/16_mcp_and_agent_toolchains.md) | Replicating closed-source AI agent toolchains & MCP servers |

---

## Output Standard: The Tri-Bucket Format

Every OmniREA report strictly separates findings into:
1. **Confirmed Facts**: Observed directly in decompiled AST, binary bytes, or headers (citing byte offsets or Evidence IDs).
2. **Inferences**: Hypotheses deduced from observed patterns or naming conventions.
3. **Residual Unknowns**: Unverified code paths, packed blobs, or remaining gaps.

---

## Acknowledgments & Upstream Projects

OmniREA builds upon four open-source projects, all distributed under the MIT License (see [ATTRIBUTIONS.md](ATTRIBUTIONS.md)):

* **[morluto/rea](https://github.com/morluto/rea)** (MIT License): Created the Reverse Engineer Anything (`rea-agents`) MCP server (213 tools in v6.7, 274 tools in v7.0) and immutable evidence bundle architecture.
* **[Dryxio/reagent](https://github.com/Dryxio/reagent)** (MIT License): Developed the 11-signal parity framework, formal reconstruction loop, and Unicorn differential CPU emulation.
* **[JoasASantos/REA-Prompts](https://github.com/JoasASantos/REA-Prompts)** (MIT License): Authored the 16 REAP investigation prompt templates and the Tri-Bucket reporting standard.
* **[aicodeking/leanrea](https://github.com/aicodeking/leanrea)** (MIT License): Pioneered zero-MCP fast-path CLI reconnaissance patterns, windowed slicing, and hidden bundler search.

---

## Contributing

Contributions, playbooks, and tests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md) before opening an issue or pull request.

---

## License

OmniREA is open-source software licensed under the [MIT License](LICENSE). See [ATTRIBUTIONS.md](ATTRIBUTIONS.md) for third-party acknowledgments.
