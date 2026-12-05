# Playbook 11: Electron, Node.js & Web Bundle Reconstruction

## Intent & Triggers
Use when inspecting Electron desktop apps (`app.asar`), auditing `preload.js` / `contextBridge` / `ipcMain` security boundaries, tracing minified Webpack/Vite/Rollup bundles, or mapping web endpoints.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <app.asar> --deep --json` to parse the Chromium Pickle ASAR header natively (listing packaged file count and sample entries without unpacking).
- Run `omnirea triage <app.asar|extracted-dir> --json` to extract URLs, WebSocket endpoints, tokens, and hidden `.vite/` / `.webpack/` files with `±60` character context windows and exact byte offsets.
- Run `npx @electron/asar extract app.asar ./dist-copy` (on a working copy) + `rg -uu "contextBridge|ipcMain\.handle|ipcRenderer\.(send|invoke)|shell\.openExternal" ./dist-copy/`.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `analyze_javascript_application` (`detail: "summary"` first on large apps, then targeted `source_paths`) to build the complete main/preload/renderer IPC graph.
- Call `inspect_electron_fuses`, `trace_javascript_semantics`, `recover_javascript_sources`, and `compare_source_to_bundle`.
- Verify clean-room JS reconstructions with `omnirea verify <reconstructed.js> --reference <original.js> --json`.

## Ready-to-Paste Investigation Prompt
> "Map the Electron anatomy of `<app.asar>`: main entry, preload scripts, `contextBridge` APIs, `ipcMain` handlers, and Electron fuses. Flag any unvalidated renderer inputs reaching `child_process`, `fs`, or `shell.openExternal`, citing exact file paths and byte offsets."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: ASAR manifest entries, Electron fuse flags, IPC channel names, and handler offsets.
- **Inferences**: Unminified module roles and state store architecture.
- **Residual Unknowns**: Native `.node` addon internals (escalate to Playbook 03) or remote server API responses.
