# Playbook 09: Kernel Drivers & IOCTL Attack Surface Analysis

## Intent & Triggers
Use for static inspection of Windows kernel drivers (`.sys`), Linux kernel modules (`.ko`), device object ACLs, `IRP_MJ_DEVICE_CONTROL` dispatch tables, and IOCTL input/output buffer validation boundaries.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <driver.sys> --deep --json` to inspect PE/ELF architecture, section layout, entropy, and imported kernel APIs (`ntoskrnl.exe`, `FLTMGR.SYS`, `HAL.dll`).
- Run `omnirea triage <driver.sys> --json` to surface device symbolic links (`\\DosDevices\\...`, `\\Device\\...`) and SDDL ACL strings (`D:P(A;;GA;;;SY)`).

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `open_binary`, `binary_overview`, `list_names`, and `analyze_function` starting from `DriverEntry` / `init_module`.
- Trace `DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL]` with `procedure_pseudo_code` and `xrefs`.
- Enumerate every IOCTL switch case, transfer method (`METHOD_BUFFERED`, `METHOD_IN_DIRECT`, `METHOD_NEITHER`), `ProbeForRead`/`ProbeForWrite` checks, and `MmMapIoSpace`/`ZwOpenSection` calls.

## Ready-to-Paste Investigation Prompt
> "Perform a static-only audit of `<driver.sys>`: locate `DriverEntry`, device creation ACLs (SDDL), and the `IRP_MJ_DEVICE_CONTROL` handler. Enumerate all IOCTL codes, their transfer methods, buffer size validations, and any unsafe pointer or physical-memory primitives with hex addresses. Do not load or execute the driver."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Device names, SDDL strings, IOCTL hex codes, handler addresses, and observed bounds checks.
- **Inferences**: Intended user-mode client contract and risk ranking of unguarded IOCTLs.
- **Residual Unknowns**: Device ACL overrides applied via INF installer files or runtime registry policies.
