# Playbook 16: CLI Tools, MCP Servers & Agent Toolchains

## Intent & Triggers
Use when inspecting packaged CLI tools or Model Context Protocol (MCP) servers (`npm`, `PyPI`, compiled Node/Go/Rust binaries), recovering JSON-RPC tool schemas, auditing outbound network endpoints, and verifying offline clean-room replicas.

## Tier-1 Fast Path (Zero-MCP CLI)
- Acquire a read-only local package copy (`npm pack <pkg>@<ver>` and unpack into a disposable directory without running install scripts).
- Run `omnirea scan <pkg-dir> --deep --json` and `omnirea triage <pkg-dir> --json` to map entry points, CLI flag parsers, outbound HTTP endpoints, telemetry URLs, and auth headers with `±60` char context.
- Inspect MCP wire schemas cleanly by spawning the server over stdio (`initialize` -> `tools/list`) in an isolated environment without external credentials.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `analyze_javascript_application` and `trace_javascript_semantics` on bundled MCP servers to map every registered tool name, Zod/JSON input schema, handler dispatcher, and local vs cloud execution boundary.
- Call `compare_javascript_export_shapes` and `omnirea verify <replica.js> --reference <original.js> --json` to validate clean-room schema and behavioral parity.

## Ready-to-Paste Investigation Prompt
> "Audit the CLI/MCP package at `<target-dir>` statically: extract its entry points, CLI flags, registered MCP tool schemas, outbound network calls, and filesystem/subprocess boundaries. Separate confirmed code paths from inferences and flag any undocumented network telemetry."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Entry points, registered tool names/schemas, outbound endpoints, and subprocess call sites.
- **Inferences**: Remote backend API contracts or undocumented feature flags.
- **Residual Unknowns**: Server-side cloud responses or runtime-fetched remote configuration payloads.
