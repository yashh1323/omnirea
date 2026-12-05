# Playbook 01: Getting Started & Unfamiliar Application Triage

## Intent & Triggers
Use when encountering an unfamiliar application, binary, archive, or web bundle for the first time. The goal is rapid architectural orientation and target routing without firing up heavy decompilers prematurely.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <target> --deep --json` to detect magic bytes (PE, ELF, Mach-O, ASAR, WASM, APK, SQLite), compute hashes, measure Shannon entropy, and map recommended Tier-2 MCP tools.
- Run `omnirea triage <target> --json` (chunked windowed regex) or `rg -uu` to surface endpoints, keys, IPC channels, and strings with byte offsets.

## Tier-2 Deep Path (REA MCP & ReAgent)
- If `omnirea scan --deep` flags compiled native code, high entropy (>7.2), or packed logic, invoke `open_binary`, `binary_overview`, and `inspect_artifact` in REA MCP.
- For Electron or JS applications, call `analyze_javascript_application` (`detail: "summary"`) to recover module dependencies.

## Ready-to-Paste Investigation Prompt
> "Map the main components, entry points, and the three most interesting attack or feature surfaces worth investigating first in `<target>`. Cite SHA-256 hashes, file formats, and byte offsets for every Confirmed Fact. Do not execute the binary."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: File format, CPU architecture, SHA-256, linked libraries, and high-confidence entry points.
- **Inferences**: Hypothesized purpose of main subsystems inferred from exported symbols or bundle names.
- **Residual Unknowns**: Unidentified binary sections, high-entropy/packed blobs, or deferred code paths.
