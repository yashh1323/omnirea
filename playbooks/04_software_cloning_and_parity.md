# Playbook 04: Clean-Room Software Cloning & Parity Verification

## Intent & Triggers
Use when reconstructing an algorithm, protocol parser, or application feature cleanly in TypeScript, Python, C/C++, or Rust with formal proof of behavioral equivalence.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <target> --deep` and `omnirea triage <target> --json` to map entry points, constants, and surrounding data structures without upfront MCP bloat.
- For JavaScript/TypeScript reconstructions, run `omnirea verify <reconstructed.js> --reference <original.js> --json` to execute 10 static parity signals plus 200 live isolated `node:vm` differential fuzz vectors per shared function.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Use REA MCP (`analyze_function`, `procedure_pseudo_code`, `build_reconstruction_obligation_ledger`, `evaluate_reconstruction_coverage`, `verify_reconstruction`) to capture all edge cases and error states.
- For native C/C++/Rust functions, apply ReAgent's 11-signal parity engine (`re-agent parity`) and Unicorn Engine differential CPU emulation (`re-agent benchmark`) inside isolated candidate build overlays.

## Ready-to-Paste Investigation Prompt
> "Reconstruct `<target_function>` from `<target>` cleanly in `<language>` without copying proprietary code. Produce a `CLONE_SPEC.md` specifying inputs, outputs, constants, error states, and edge cases, then verify behavioral equivalence across all 11 parity signals and differential test vectors."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Exact verified inputs/outputs, constants, and differential test pass counts.
- **Inferences**: Idiomatic type names and higher-level invariants inferred from low-level code.
- **Residual Unknowns**: Untested error branches, external side effects, or environment-dependent timing behavior.
