# Playbook 07: Firmware & Embedded IoT System Analysis

## Intent & Triggers
Use when triaging flash dumps, `.bin`/`.img` router or IoT firmware images, SquashFS/JFFS2 root filesystems, bare-metal MCU binaries (ARM Cortex-M, ESP32, MIPS, RISC-V), or OTA update mechanisms.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <firmware.bin> --deep --json` to check container magic, Shannon entropy (detecting encrypted vs compressed images), and file hashes.
- Run `omnirea triage <firmware.bin> --json` (chunked streaming scan) to extract hardcoded URLs, OTA endpoints, certificates, and credentials with byte offsets without loading gigabytes into memory.
- Use `binwalk` or `unsquashfs` on a disposable working copy when extracting embedded filesystems.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `inspect_firmware_regions` and `extract_firmware` to map partitions, load addresses, and rootfs entries.
- Open extracted native daemons or bare-metal images with `open_binary`, `list_segments`, `search_bytes`, and `analyze_function` to reconstruct memory maps, peripheral MMIO base addresses, and OTA signature checks.

## Ready-to-Paste Investigation Prompt
> "Triage `<firmware.bin>` statically: map its container partitions, identify CPU architecture and endianness, list init scripts and network services, and audit the OTA update verification flow (URL, signature validation, flash write path). Cite exact byte offsets for every finding."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Partition offsets, entropy profile, CPU architecture, extracted scripts, and verified OTA checks.
- **Inferences**: Peripheral register mappings or RTOS task roles inferred from string literals.
- **Residual Unknowns**: Encrypted bootloader stages, hardware OTP keys, or external cloud-signed payloads.
