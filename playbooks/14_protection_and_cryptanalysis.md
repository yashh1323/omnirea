# Playbook 14: Obfuscation, Packing & Cryptanalysis

## Intent & Triggers
Use when identifying binary packers (UPX, VMProtect, Themida), diagnosing control-flow flattening (OLLVM), reversing string decryption loops, recovering custom ciphers, or solving crackme/CTF challenges.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <binary> --deep --json` to inspect section names, raw-vs-virtual size mismatches (strong packing indicator when `rawSize == 0` and `virtualSize > 0`), and Shannon entropy (>7.2).
- Run `omnirea triage <binary> --json` to check whether strings are plaintext or encrypted/encoded.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `open_binary`, `list_segments`, `search_bytes` (for standard crypto constants: AES S-box `63 7c 77 7b`, SHA-256 `6a09e667`, ChaCha20 `"expand 32-byte k"`), and `analyze_function`.
- Trace decryption stubs with `procedure_pseudo_code`, `trace_native_values`, and `xrefs`.
- Reconstruct the recovered cipher or validation function cleanly and verify behavioral equivalence with `omnirea verify <reconstructed.js> --reference <original.js>` (for JS) or ReAgent Unicorn emulation (for native binaries).

## Ready-to-Paste Investigation Prompt
> "Analyze packing, obfuscation, and cryptographic routines in `<target>`: report section entropy, packer indicators, crypto constants (S-boxes/IVs/moduli), and decompile the string-decryption or validation routine with full instruction-to-algorithm proof. Reconstruct the algorithm cleanly with deterministic test vectors."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Section entropy, crypto magic constants, key schedule/transform steps, and verified test vectors.
- **Inferences**: Compiler/obfuscator toolchain (OLLVM, commercial packer) and intended cipher family.
- **Residual Unknowns**: Dynamically unpacked code layers not yet dumped from an isolated sandbox.
