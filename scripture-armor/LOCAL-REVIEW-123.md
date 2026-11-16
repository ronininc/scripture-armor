# Local review 1.2.3, not deployed

Source base: 46f081b, the independently tested standalone output-seal provider. This branch changes the review version, permits explicitly digest-pinned reuse of already-pruned runtime trees, and sets the native executable's deployment target to macOS 14 to match Info.plist.

Runtime reuse is not a signature bypass: the existing 1.2.2 app's strict/deep code signature was verified, then its actual runtime bytes inventoried and the inventory SHA256 supplied explicitly. Its older BUNDLE manifest predates signing of five native executables, so those stale hashes were not accepted. Normal unpruned builders retain their required-path gate. Reuse rejects missing, extra, changed and denied paths. Runtime executables also pass real prerequisite startup checks.

Full native build uses SCRIPTURE_CLONE_RUNTIMES=1 plus SCRIPTURE_VERIFIED_RUNTIME_MANIFEST and SCRIPTURE_VERIFIED_RUNTIME_SHA256. No download is performed. The build's ordinary output is ad-hoc signed; local review was subsequently signed using the existing Developer ID Keychain workflow. The final BUNDLE inventory was refreshed after nested signing and before the final outer application signature, avoiding stale post-signing hashes.

This full variant embeds Ghidra/JDK but still requires installed Node >=24. It does not prove streamed runtime delivery, paid customer activation, production fleet isolation or a clean-Mac installation. No release upload or owner installation was performed. Not notarized.
