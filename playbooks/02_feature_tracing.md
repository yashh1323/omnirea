# Playbook 02: Feature Tracing (Button to Effect)

## Intent & Triggers
Use when explaining how a single feature works end-to-end, tracing a UI button or CLI command down to disk writes or network calls, or extracting business rules from an application.

## Tier-1 Fast Path (Zero-MCP CLI)
- **Web / Electron**: Run `omnirea triage <app-dir> --json` and `rg -uu "addEventListener|onClick|ipcRenderer\.(send|invoke)" <app-dir>` to find trigger sites with exact offsets.
- **Native Binaries**: Run `omnirea scan <binary> --deep` to identify format, architecture, and linked DLLs/frameworks, then search string anchors (`rg -o -U ".{0,80}<button-label>.{0,80}" <binary>`).

## Tier-2 Deep Path (REA MCP & ReAgent)
- **Web / Electron**: Invoke `analyze_javascript_application` and `trace_application_feature` to resolve cross-module imports and preload IPC handlers.
- **Native GUI**: Invoke `open_binary`, `trace_native_ui_action`, `trace_call_path`, and `analyze_function` to follow UI dispatch handlers to Win32/Cocoa/POSIX syscalls.

## Ready-to-Paste Investigation Prompt
> "Start at the `<button/action>` handler in `<target>` and trace execution until the final disk write, database mutation, or network transmission. List every module, IPC channel, and function along the chain with exact file offsets or hex addresses. Do not execute the binary in this step."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Exact trigger handler, call chain, IPC channels, and sink offsets.
- **Inferences**: Role of unnamed minified helpers or intermediate state objects.
- **Residual Unknowns**: Dynamically loaded plugins, remote server responses, or runtime-only callbacks.
