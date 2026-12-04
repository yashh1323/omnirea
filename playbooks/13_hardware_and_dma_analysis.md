# Playbook 13: DMA & Hardware-Assisted Security Research

## Intent & Triggers
Use for defensive hardware security audits: evaluating PCIe/IOMMU/VT-d DMA memory protections, studying physical memory reader toolchains statically, and auditing PCIe/USB FPGA or microcontroller firmware dumps.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <sample-or-fw> --deep --json` to classify host binaries (PE/ELF) vs raw firmware blobs, measure entropy, and inspect linked libraries (`FTD3XX.dll`, `leechcore.dll`, `vmm.dll`).
- Run `omnirea triage <target> --json` to extract PCIe vendor/device IDs, BAR config descriptors, USB descriptor strings, and host command tags with byte offsets.

## Tier-2 Deep Path (REA MCP & ReAgent)
- For firmware dumps, call `inspect_firmware_regions`, `extract_firmware`, `open_binary`, and `search_bytes` to identify soft-core/MCU architecture, TLP packet handlers, and host USB/PCIe bridge protocols.
- For host-side tooling or anti-cheat PCIe enumerators, call `analyze_function`, `procedure_pseudo_code`, and `xrefs` to document PCIe configuration-space scans, BAR checks, and page-table traversal routines statically.

## Ready-to-Paste Investigation Prompt
> "Statically analyze `<target>` for hardware/DMA research: identify how it enumerates PCIe devices/BARs or communicates with a DMA/FPGA bridge, document memory-access primitives and detection checks, and recommend IOMMU/Kernel DMA Protection hardening mitigations. Static analysis only."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Imported hardware/FTDI/PCIe libraries, TLP/USB protocol structures, and handler offsets.
- **Inferences**: Target OS kernel structure assumptions (PEB/CR3/DTB offsets) and detection gaps.
- **Residual Unknowns**: Unextracted FPGA bitstream logic (`.bit`/`.bin` netlists) or motherboard BIOS/IOMMU policy settings.
