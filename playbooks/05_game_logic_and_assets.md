# Playbook 05: Game Logic, Engine & Asset Recovery

## Intent & Triggers
Use when analyzing game engine architecture (Unity IL2CPP/Mono, Unreal Engine PAKs, Godot PCK), gameplay simulation rules, physics/difficulty curves, or asset serialization formats.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <game-dir> --deep --json` to inventory executables, `.dll`/`.so` modules, `.pak`/`.pck` archives, and `global-metadata.dat` files.
- Search exported strings and configuration tables with `omnirea triage <data-dir> --json` or `rg -uu "UnityEngine|UnrealEngine|GameAssembly" <game-dir>`.

## Tier-2 Deep Path (REA MCP & ReAgent)
- For Unity IL2CPP titles, call `inspect_il2cpp_metadata`, `open_binary` on `GameAssembly.dll`/`libil2cpp.so`, and `analyze_function` on recovered method RVAs.
- For Mono/.NET assemblies, call `inspect_managed_artifact`, `inspect_managed_members`, and `project_managed_application_graph`.
- For native engine tick loops, use `trace_call_path` and `procedure_pseudo_code`.

## Ready-to-Paste Investigation Prompt
> "Identify the game engine, asset container layout, main simulation tick loop, and the exact constants and formulas governing `<gameplay_mechanic>` in `<game_target>`. Cite class names, method RVAs, or data-table offsets for every rule."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Engine version, metadata offsets, tick-loop functions, and extracted numeric constants.
- **Inferences**: Balancing curves or entity state transitions deduced from field names.
- **Residual Unknowns**: Encrypted asset tables, server-authoritative calculations, or shader-only visual logic.
