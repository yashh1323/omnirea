---
name: omnirea
description: Two-tier autonomous reverse engineering framework. Routes between Tier 1 (fast CLI recon with zero token bloat) and Tier 2 (formal ReAgent parity verification and REA MCP decompilation).
---

# OmniREA: Two-Tier Autonomous Reverse Engineering Framework

OmniREA is a two-tier reverse-engineering routing framework. It keeps routine reconnaissance in fast zero-MCP CLI tools (avoiding megabytes of upfront MCP tool schemas) and escalates to REA MCP (`rea-agents`) and ReAgent parity verification only when decompilation, CFG analysis, or behavioral proof is required.

---

## The Two-Tier Architecture

```
                    ┌───────────────────────────┐
                    │  Incoming Target / Binary │
                    └─────────────┬─────────────┘
                                  │
                                  ▼
               ┌─────────────────────────────────────┐
               │ Tier 1: Fast CLI Recon (Zero-MCP)   │
               │  - Magic bytes, hashes, PE/ELF/ASAR │
               │  - Windowed regex string triage     │
               │  - Section layout & entropy check   │
               │  - Hidden bundler dir scan (rg -uu) │
               └──────────────────┬──────────────────┘
                                  │
                  Can Tier 1 answer the question?
                         ├── YES ──► Output Confirmed Facts (0 MCP Overhead)
                         │
                         └── NO ──► ESCALATE TO TIER 2
                                         │
                                         ▼
               ┌─────────────────────────────────────┐
               │ Tier 2: Deep REA MCP + ReAgent      │
               │  - Ghidra / IDA CFG & decompilation │
               │  - AST cross-file dataflow tracing  │
               │  - 11-signal parity verification    │
               │  - VM / Unicorn differential fuzzing│
               └─────────────────────────────────────┘
```

---

## When to Stay in Tier 1 (Fast Path)

Stay in **Tier 1** if the user asks for:
- File format, PE/ELF/Mach-O architecture, section table, entropy, or cryptographic hashes (`omnirea scan <target> --deep --json`).
- Hardcoded API keys, authorization tokens, URLs, IP addresses, or endpoints with surrounding context (`omnirea triage <target> --json`).
- Electron `.asar` manifest listing or hidden `.vite/` / `.webpack/` bundle inspection.
- Android APK manifest permissions or exported activities.
- High-level triage overview before committing to deep decompilation.

**Commands**: Use `omnirea scan`, `omnirea triage`, `rg -uu`, `dumpbin`, `readelf`, `otool`, `strings`.

---

## When to Escalate to Tier 2 (Deep Path)

Escalate to **Tier 2** immediately if the user asks for:
- Reconstructing business logic into standalone clean-room C/C++, Rust, TypeScript, or Python.
- Decompiling obfuscated functions or analyzing complex control flow graphs (CFGs).
- Cryptographic algorithm recovery (AES S-boxes, custom XOR state machines).
- Formal verification of equivalence between original and reconstructed code (`omnirea verify <candidate> --reference <orig>` for JS, or ReAgent + Unicorn CPU emulation for native binaries).
- Dynamic runtime hooks (Frida), headless debugging (GDB/Rizin), or live browser/Electron observation.

**Toolchain**: Invoke REA MCP (`npx -y rea-agents@6.7.0 mcp` on Node >=22.19, or `rea-agents@7.0.0` on Node >=22.23.4) tools (`open_binary`, `analyze_function`, `procedure_pseudo_code`, `trace_call_path`, `verify_reconstruction`).

### Twin-Tool Tie-Breakers (Common REA Neighbor Collisions)
When escalating to Tier 2 across 213+ REA tools, pick explicitly between these frequently confused pairs instead of guessing:
- **Android (`inspect_android_package` vs `inspect_adb_package`):** Use `inspect_android_package` for static inspection of a local `.apk` file (manifest, permissions, classes via JADX); use `inspect_adb_package` to inspect an already-installed package on a connected Android device via `dumpsys package`.
- **Web vs Electron (`inspect_web_page` vs `inspect_electron_page`):** Use `inspect_web_page` for a regular browser tab over CDP; use `inspect_electron_page` for a local Electron file page via its loopback CDP endpoint.
- **Feature Tracing (`trace_feature` vs `trace_application_feature`):** Use `trace_feature` for native binary strings, procedures, and xrefs; use `trace_application_feature` to trace a literal seed across an authenticated JavaScript Application Graph.
- **Diffing & Comparison (`compare_artifacts` vs `compare_bundles` vs `compare_process_captures` vs `compare_web_captures`):** Use `compare_artifacts` for two static `inspect_artifact` inventories; `compare_bundles` for two on-disk canonical Evidence bundles (absolute paths); `compare_process_captures` for two runtime process/filesystem/HTTP capture observations; and `compare_web_captures` for two passive web page inspections or recorded browser scenarios.

---

## Domain Reference Library (All 9 Progressive Guides)

When investigating specific targets, read the corresponding deep reference guide in `./references/`:
1. **Android Applications**: [`./references/android-applications.md`](./references/android-applications.md) (APK layout, JNI, permissions, storage/crypto)
2. **Connection & Recovery**: [`./references/connection-and-recovery.md`](./references/connection-and-recovery.md) (MCP connection diagnostics, deadlines, provider fallbacks)
3. **Evidence Workflows**: [`./references/evidence-workflows.md`](./references/evidence-workflows.md) (Exporting/importing immutable evidence bundles)
4. **JavaScript & Electron**: [`./references/javascript-applications.md`](./references/javascript-applications.md) (AST dataflow, sourcemaps, IPC `contextBridge`)
5. **MCP & CLI Toolchains**: [`./references/mcp-and-cli-toolchains.md`](./references/mcp-and-cli-toolchains.md) (Reversing MCP servers, schemas, and offline clean-room replicas)
6. **Native Binaries & Artifacts**: [`./references/native-and-artifacts.md`](./references/native-and-artifacts.md) (PE/ELF/Mach-O sections, symbols, imports/exports)
7. **ReAgent Formal Verification**: [`./references/reagent-integration.md`](./references/reagent-integration.md) (11 parity signals, candidate overlays, Unicorn differential emulation)
8. **REAP Prompt Templates**: [`./references/reap-prompt-templates.md`](./references/reap-prompt-templates.md) (All 16 domain investigation templates and wildcard prompt)
9. **Runtime Observation & Frida**: [`./references/runtime-observation.md`](./references/runtime-observation.md) (Bounded dynamic hooking, API tracing)

---

## The Tri-Bucket Output Standard

Every OmniREA report must structure findings into three distinct buckets:
1. **Confirmed Facts**: Citing concrete proof (file path, line number, byte offset, or Evidence ID).
2. **Inferences**: Hypotheses deduced from observed naming conventions or call patterns.
3. **Residual Unknowns**: Unresolved gaps or code paths protected by encryption/packing.
