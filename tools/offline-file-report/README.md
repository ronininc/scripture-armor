# Offline file assessment wrapper

    node tools/offline-file-report/armor-file-report.mjs ARMOR_PROJECT_DIR INPUT_FILE

Set `ARMOR_PROJECT_DIR` to the project directory of a trusted, compatible
Scripture Armor installation or checkout that provides `sandbox-review.mjs`.
This standalone opt-in wrapper does not install, enable, or replace the OS
sandbox. It takes one nonempty regular file up to 16 MiB and rejects symlinks.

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
