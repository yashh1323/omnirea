# Playbook 08: Android APK & Mobile Application Audit

## Intent & Triggers
Use for static security and privacy audits of Android `.apk`/`.aab` packages, tracing UI actions from Java/Kotlin through JNI (`RegisterNatives`) into `.so` native libraries, and auditing local storage or crypto routines.

## Tier-1 Fast Path (Zero-MCP CLI)
- Run `omnirea scan <app.apk> --deep --json` to confirm APK ZIP structure, size, and SHA-256.
- Extract a working copy (`apktool d -f -s -r <app.apk> -o ./apk-work`) and run `omnirea triage ./apk-work --json` to extract endpoints, API keys, and Firebase/cloud URLs with file offsets.
- Inspect native `.so` libraries under `lib/arm64-v8a/` with `omnirea scan ./apk-work/lib/arm64-v8a --json`.

## Tier-2 Deep Path (REA MCP & ReAgent)
- Call `inspect_android_package`, `decode_android_resources`, `search_android_classes`, `inspect_android_class`, `inspect_android_method`, and `trace_android_references`.
- Call `project_android_application_graph` to map exported Activities, Services, BroadcastReceivers, and ContentProviders.
- Escalate `.so` JNI targets to `open_binary` + `analyze_function` or bounded `instrument_with_frida` on an isolated test device/emulator.

## Ready-to-Paste Investigation Prompt
> "Perform a static audit of `<app.apk>`: list dangerous permissions, exported Android components, network endpoints, local storage/crypto implementations, and trace `<feature>` from the Activity/Composable across JNI into any `.so` library. Cite class, method, and file offsets."

## Tri-Bucket Deliverable Checklist
- **Confirmed Facts**: Manifest permissions, exported components, verified endpoints, and Java/JNI call chains.
- **Inferences**: Purpose of obfuscated ProGuard/R8 classes inferred from Android framework calls.
- **Residual Unknowns**: Runtime-downloaded DEX payloads, SafetyNet/Play Integrity server verdicts, or packed native stubs.
