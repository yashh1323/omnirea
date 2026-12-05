# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.1.x` | Yes |
| `< 1.1.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using GitHub Security Advisories:
- https://github.com/yashh1323/omnirea/security/advisories/new

Include:
1. Affected command, file, or configuration target.
2. Minimal local reproduction steps (using dummy/synthetic inputs).
3. Observed impact and any suggested remediation.

Reports are reviewed promptly and handled with coordinated disclosure.

## Defensive & Static-First Safety Scope

- **Tier-1 CLI (`omnirea scan`, `omnirea triage`)** operates statically on bytes without executing target binaries.
- **Tier-2 Differential VM Verification (`omnirea verify --reference`)** evaluates JavaScript functions inside a dedicated zero-permission Node `--permission` (or `--experimental-permission` on Node 20) subprocess (`env: { SystemRoot }` only on Windows, `{}` on POSIX, zero filesystem/spawn/worker/addon flags) with a `node:vm` `Object.create(null)` realm configured with `codeGeneration: { strings: false, wasm: false }`, a 500 ms per-stage VM execution timeout, and a 3,000 ms hard subprocess `SIGKILL` cap. Still treat untrusted code with standard caution.
- **Untrusted Native Binaries**: Never attach dynamic debuggers (GDB, LLDB, Frida) to unknown or untrusted executables directly on a host workstation. Always use an isolated virtual machine or Windows Sandbox.
- **Safe Setup**: `omnirea setup` never executes arbitrary shell strings (`shell: false`), preserves existing MCP servers, creates `.omnirea.bak` backups before modifying files, and supports `--dry-run`.
