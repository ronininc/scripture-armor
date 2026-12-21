# Local selected-file fixed scan

The native file drop/chooser runs only `LocalFrozenDropReview`. It opens one regular selected file without following symlinks, checks the held descriptor's metadata and bytes before and after a distinct one-shot OS consent, and passes the descriptor-backed stream once to `LocalDropOfflineRunner`. The selected URL is not reused, exported or passed to a child. The app does not write a plaintext copy. Success is a validated local-only advisory receipt; no HTTP or old token fallback exists in this path. This is **not** encrypted ingress, device enrollment, tenant admission, report release, or a broad grammar scan.

## Private native build input

`BundledLocalDropOfflineRunner.fromSignedProduct` remains disabled by default. It accepts only the strict authenticated Armor application and the two exact resources under `Contents/Resources/native-fixed-drop/`:

- `node`: byte SHA-256 `6f32069480ec14d52b6d7b1f3c7124cfbbc46203abf5ddf5c65b127435f3f329`, Developer ID identifier `node`, team `HX7739G8FX`, CDHash `7175c5b3761a2d5fbc7abac882c05f83c0f03f32`. Vendor binary must remain byte-identical and vendor-signed. The existing generic nested signing loop re-signs Mach-O files; a separately reviewed private package profile must explicitly attest/preserve this exact vendor identity before the runtime can ship. No signing-policy exception is installed here.
- `fixed-text-stream-worker.mjs`: exact PR #51 `f69b5f6cb4d490604cb6978b5cfe0d205863f89d`, SHA-256 `9d0b35d15c15970e588b72133d500467ffe4ff5d11526a187c739dadc72d62bb`.

Fixed child executable is `/usr/bin/sandbox-exec`. SBPL is stricter than #51 for the embedded immutable vendor runtime: no global filesystem metadata, Mach bootstrap, or system logger allowances. The reviewed script bytes are passed to Node by value after pin verification; the analyzed bytes are separate anonymous stdin obtained from the held descriptor. No caller-provided command, script, path or environment is accepted. Child stderr is discarded and stdout is bounded to 8 KiB and structurally validated against size, SHA, EOF, and fixed result schema before the native alert. Only the three fixed UTF-8 checks emit advisory counts; unsupported input issues no local completion receipt.

Fixture: `native-bundled-local-drop.swift` is compiled with `ARMOR_AUTH_TESTS` and uses a fake OS decision. It still requires the real exact pinned Node/worker and compares the full SBPL string to the upstream profile minus exactly those three permissions. The separate containment fixture verifies unrelated synthetic file contents, metadata, writes, execution and loopback are denied. The optional 1 GiB native fixture enforces >16 MiB/s and verifies both a boundary and tail marker, exact byte count, digest and EOF with long or dense lines, using test-only consent. Only the private worktree carries this change; no signed app or installed entitlement was produced.

## Separate future ciphertext handoff

Never chmod, set flags on, or reopen owner-selected originals by name to satisfy the encrypted helper. Do not write plaintext staging files. The existing encrypted admission helper requires a *ciphertext-only*, one-shot, read-only, owner-0400 regular single-link `UF_IMMUTABLE` descriptor with exact signed ciphertext size and SHA-256. A future integration may duplicate an already qualifying ciphertext FD or use exclusive authenticated ciphertext-only staging inside the approved isolated workspace, verify/consume the same descriptor and never reopen its pathname on the worker side. Local plaintext consent in this branch is not sufficient authority to call the encrypted helper, mint a sealed key, or release a report. No ciphertext or helper was activated or implemented here.

## Legacy inventory

The catalog disposition is audit metadata only; it cannot run or admit an entry. No legacy registry executor participates in the native file-drop route. The limited fixed-text source candidate is not a replacement for other catalog entries or proof of binary/archive coverage. The [catalog disposition](../offline-static-review/catalog-disposition.mjs) accounts for every checked-in identity without interpreting any entry's runnable flag or command.
