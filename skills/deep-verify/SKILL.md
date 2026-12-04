---
name: deep-verify
description: Tier-2 formal reverse engineering and code reconstruction verification engine. Incorporates ReAgent 11-signal parity heuristics, JS VM differential fuzzing, and Unicorn CPU emulation.
---

# Tier-2: Deep Parity Verification Engine

Use this skill when clean-room code reconstruction, decompilation, or behavioral equivalence validation is required.

## Automated CLI Check (JavaScript/TypeScript Reconstructions)

Run OmniREA's built-in 11-signal static + 200-vector `node:vm` differential verifier:

```bash
omnirea verify ./reconstructed.js --reference ./original.js --json
```

If `--reference` is omitted, Signal 11 is honestly reported as `SKIPPED` (static audit only).

## The 11 Parity Verification Signals

Aligned with ReAgent (`re_agent/parity/signals.py`) and differential verification:

1. **Missing Implementation Check**: Flags absent or empty function bodies (`FAIL`).
2. **Stub & Unimplemented Markers**: Catches `TODO`, `FIXME`, `NOTSA_UNREACHABLE`, `unimplemented!()` (`FAIL`).
3. **Trivial Forwarding Stub**: Flags short bodies with zero control flow forwarding directly to hooks (`WARN`).
4. **Function Body Density**: Flags tiny source implementations compared to expected logic density (`WARN`).
5. **Control-Flow Topology & Complexity**: Compares branch/loop counts and cyclomatic complexity.
6. **Outgoing Call-Graph Surface**: Audits callee identifiers and call counts against reference.
7. **Numeric & Cipher Constants**: Verifies magic numbers, modulus values, and bitmask constants.
8. **Bitwise, Modulus & Endianness Ops**: Audits shifts, masks, XOR, and byte-order semantics.
9. **Floating-Point & NaN Guards**: Checks float/Math sensitivity and explicit `NaN` handling.
10. **Input Validation & Error Paths**: Verifies guard clauses, bounds checks, and exception semantics.
11. **Differential Execution Equivalence**:
    - **JS/TS targets**: Runs 200 deterministic + seeded PRNG inputs side-by-side in isolated `node:vm` sandboxes (`omnirea verify --reference`).
    - **Native C/C++/Rust targets**: Executes original binary and compiled candidate side-by-side in **Unicorn Engine** (`re-agent benchmark` / REA `verify_reconstruction`).

## Deliverable: `CLONE_SPEC.md`

Every Tier-2 reconstruction produces a `CLONE_SPEC.md` documenting exact type signatures, edge cases, Tri-Bucket evidence, and passing differential test results.
