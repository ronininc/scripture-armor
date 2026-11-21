# Offline file assessment wrapper

    node tools/offline-file-report/armor-file-report.mjs ARMOR_PROJECT_DIR INPUT_FILE

Set `ARMOR_PROJECT_DIR` to the project directory of a trusted, compatible
Scripture Armor installation or checkout that provides `sandbox-review.mjs`.
This standalone opt-in wrapper does not install, enable, or replace the OS
sandbox. It takes one nonempty regular file up to 16 MiB and rejects symlinks at the final file component.

The wrapper accepts only a matching static review receipt that reports no
network access, target execution, command authority, vault access or copied
owner keys. It emits a hash and finding/limitation counts, not file contents.
Missing, denied or invalid receipts fail closed; there is no fallback.

Exit status: 0 receipt issued; 3 limited review; 2 no valid receipt.
A receipt is not a guarantee that the file is safe. Before using client
material, verify a successful synthetic review using the installed sandbox on
the actual host.

    node --test tools/offline-file-report/armor-file-report.test.mjs

These fixture tests verify the wrapper's behavior, not host isolation.

## Main checkout: focused macOS lane

The checkout's root now provides a static-only reviewer, adapted from the
deny-default Seatbelt launch pattern. The worker receives bytes over a pipe
and does not receive a target path. It creates no per-review workspace, writes
no input to disk, receives no owner environment or credentials, runs no input,
and admits no custom tools, read roots, commands, or retention paths.
No Linux lane is supplied by this checkout; this native adapter also refuses
root, missing/denied sandbox setup, incompatible runtimes, and invalid worker
output. It never falls back to an unsandboxed worker.

The focused reviewer always returns **limited** (CLI exit 3 with a JSON receipt)
when the static worker completes. It checks only a few fixed text indicators,
including a private-key header marker, disabled TLS verification and enabled
debug configuration. Archive, binary/unsupported text and oversized text
cannot receive a clean verdict. No file content or matched value is emitted.
The CLI receipt contains a hash; keep that receipt private unless authorized
to share it. The CLI rejects a symlink at the final file component; use a
physical path under a trusted, stable local parent directory.

For a harmless native smoke test, run the following in normal macOS Terminal
as a non-root user. Set PROJECT to the path of this trusted checkout.

    P="$(mktemp -d /private/tmp/armor-offline-smoke.XXXXXXXX)" &&
      printf 'DEBUG=true\n' > "$P/example.txt" &&
      node "$PROJECT/tools/offline-file-report/armor-file-report.mjs" "$PROJECT" "$P/example.txt"

Expected for this focused reviewer: JSON with `status` of `limited`,
`findingCount` of 1, `sandbox` of `macos-seatbelt`, false target-execution,
command-authority, network/vault/key-copy flags, and exit 3. Exit 2 with no
receipt is a refusal, not a successful native test. A successful smoke test
shows a benign process completed in the native lane; it does not, by itself,
prove every denial property.

    node --test tools/offline-file-report/*.test.mjs

The focused tests cover the worker with harmless fixtures and verify
fail-closed behavior when native launch is unavailable. The managed executor
used to assemble this adapter refused Seatbelt initialization
(`sandbox_apply: Operation not permitted`); host confinement was not verified
there. Do not mistake these tests or an existing installed reviewer's receipt
for a native proof of this new adapter.
