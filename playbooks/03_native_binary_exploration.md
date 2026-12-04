# Playbook 03: Native Binary Exploration (PE, ELF, Mach-O)

## Intent & Triggers
Use for structured static triage of Windows `.exe`/`.dll` (PE/COFF), Linux/Android `.so`/ELF, or macOS/iOS Mach-O executables, including section layouts, imports, exports, and function deep-dives.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <binary> --deep --json` to extract format, CPU architecture, section names, Shannon entropy, packer hints, and native `dumpbin` / `readelf` dependencies.
- **Windows**: `dumpbin /headers /imports /exports <binary>`
- **Linux**: `readelf -h -S -d -s <binary>` and `objdump -d <binary>`
- **macOS**: `otool -hv -L <binary>` and `nm -u <binary>`

## Tier-2 Deep Path (REA MCP & ReAgent)
- Invoke `open_binary` followed by `binary_overview`, `list_segments`, `inspect_pe_resources` (Windows) or `inspect_macho` (macOS).
- For specific functions, call `analyze_function`, `procedure_pseudo_code`, `procedure_callers`, `procedure_callees`, and `xrefs`.

## Ready-to-Paste Investigation Prompt
> "Produce a static triage map of `<binary>`: file format, architecture, section headers, entropy/packing indicators, linked imports grouped by capability (network, filesystem, crypto, process, registry), and candidate entry points. Decompile `<target_function>` and map its callers and callees with hex address ranges."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Architecture, SHA-256, section table, imported symbols, and decompiled pseudocode with addresses.
- **Inferences**: Subsystem responsibilities inferred from API groupings and string references.
- **Residual Unknowns**: Stripped indirect calls (`call rax`), packed sections with entropy > 7.2, or runtime-resolved `GetProcAddress` imports.
