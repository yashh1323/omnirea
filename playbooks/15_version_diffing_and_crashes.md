# Playbook 15: Cross-Architecture & Version Diffing

## Intent & Triggers
Use when comparing two versions of an application or binary (v1 vs v2) to find silent security fixes, regressions, or API shifts, or comparing x86_64 vs ARM64 builds for behavioral parity.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <v1> --deep --json` and `omnirea scan <v2> --deep --json` to diff file sizes, SHA-256 hashes, section tables, linked DLLs/shared libraries, and entropy in under 100 ms.
- Run `omnirea triage <v1> --json` and `omnirea triage <v2> --json` to spot newly added/removed API endpoints, feature flags, or hardcoded URLs.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `compare_application_versions`, `compare_bundles`, `compare_artifacts`, and `compare_functions` to isolate modified functions and export-shape changes (`compare_javascript_export_shapes`, `compare_wasm_interfaces`).
- Call `match_native_functions` and `find_changed_behavior` across x86_64 and ARM64 binaries to pinpoint platform-specific divergence.
- For recorded crashes introduced in a new version, call `inspect_recorded_crash` and correlate with the changed function diff.

## Ready-to-Paste Investigation Prompt
> "Compare `<v1_target>` against `<v2_target>`: summarize structural inventory changes (sections, imports, exports, endpoints) first, then diff modified functions to pinpoint behavior changes, added security validations, or regressions. Cite exact symbol names and addresses in both versions."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Inventory deltas, matched/modified function pairs, and concrete control-flow or API diffs.
- **Inferences**: Root intent behind silent patches or cross-architecture workarounds.
- **Residual Unknowns**: Unmatched stripped functions renamed/inlined across compiler versions.
