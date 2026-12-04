# Playbook 06: WebAssembly (WASM) Portability & Decompilation

## Intent & Triggers
Use when auditing `.wasm` modules, mapping JS-to-WASM glue bindings, recovering linear memory layouts, or planning clean-room ports of native simulation cores to WebAssembly.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <module.wasm> --deep --json` to confirm `\0asm` magic, entropy, and routing plan.
- Run `omnirea triage <web-bundle-dir> --json` to locate JS loader glue (`WebAssembly.instantiate`, `Module.asm`, exported function wrappers) and embedded endpoints.
- If `wabt` is installed: `wasm-objdump -x <module.wasm>` to list imports, exports, tables, and data segments in one pass.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `inspect_wasm_artifact` to enumerate sections, imports, exports, and disassembled WAT functions.
- Call `compare_wasm_interfaces` when diffing module versions or checking clean-room ABI compatibility.
- Use `analyze_javascript_application` on the companion JS loader to trace marshaled pointers and linear memory views.

## Ready-to-Paste Investigation Prompt
> "Inspect `<module.wasm>` and its JavaScript glue loader. Inventory every imported host function, exported symbol, linear memory data segment, and the calling protocol between JS and WASM. Reconstruct `<target_export>` with byte-accurate test vectors."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: WASM export/import signatures, memory segment offsets, and JS glue call sites.
- **Inferences**: Original source language (Rust/C++/Emscripten/Go) and recovered struct layouts.
- **Residual Unknowns**: Indirect `call_indirect` table targets populated dynamically at runtime.
