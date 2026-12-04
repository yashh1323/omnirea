# Playbook 12: Anti-Cheat, DRM & Licensing Architecture

## Intent & Triggers
Use for defensive security study of anti-cheat services, DRM/entitlement validation architectures, integrity checks, and evaluating the strength of protections inside your own software.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <binary> --deep --json` to inspect Shannon entropy (>7.2 flags packing/virtualization), section table anomalies (`.vmp`, `UPX0`, `.themida`), and imported integrity/crypto DLLs.
- Run `omnirea triage <target> --json` to locate license endpoints, certificate pinning anchors, telemetry URLs, and entitlement status strings with exact offsets.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `open_binary`, `binary_overview`, `inspect_signature`, and `analyze_function` to document entitlement validation routines, local cache verification, and anti-debug/anti-VM checks (`IsDebuggerPresent`, `NtQueryInformationProcess`, `RDTSC`).
- Use `compare_application_versions` to track protection hardening changes across releases of your own product.

## Safety & Defensive Scope
Document algorithmic validation flows, trust boundaries, telemetry payloads, and hardening gaps strictly for defensive security research, interoperability documentation, or auditing your own products. Do not produce bypasses or patches for third-party protections.

## Ready-to-Paste Investigation Prompt
> "Document the entitlement/integrity validation architecture in `<target>`: local vs remote checks, disk state formats, anti-debug/integrity probes, and failure paths. Identify which checks are load-bearing versus easily weakened, citing exact addresses and static evidence only."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Signature posture, entropy/packer signatures, entitlement APIs, and check addresses.
- **Inferences**: Server-side attestation contract and threat model assumptions.
- **Residual Unknowns**: Virtualized/VM-protected handlers or server-side behavioral telemetry scoring.
